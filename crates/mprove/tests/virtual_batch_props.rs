//! The batching seam is checked against independent packed-table evaluations.
use mfield::{tower256::F256 as F, K};
use mhash::Transcript;
use mpoly::{PolyId, VirtualClaim};
use mprove::virtual_batch::{self as batch, Component};
use msumcheck::BitTab;
use std::sync::Arc;

fn random(s:&mut u128)->F {
    *s=s.wrapping_mul(0xda942042e4dd58b5).wrapping_add(918273);
    let lo=K(*s);*s=s.rotate_left(43).wrapping_add(0xafedeab331);
    F{lo,hi:K(*s)}
}
fn eval(table:&BitTab,point:&[F])->F {
    let values:Vec<K>=(0..table.bits).map(|i|K(table.bit(i) as u128)).collect();
    mpoly::mle_eval256(&values,point)
}
fn authenticated(components:&[Component],tables:&[Arc<BitTab>],claims:&[VirtualClaim])->bool {
    claims.len()==components.len() && claims.iter().zip(components).zip(tables).all(|((q,c),table)|
        q.poly==c.id && q.point.len()==c.variables && eval(table,&q.point)==q.value)
}

#[test]
fn heterogeneous_virtual_tables_share_one_point_without_commitment() {
    let mut seed=918273u128;
    for variables in [[0,0,0],[0,2,4],[9,6,7]] {
        let components:Vec<_>=variables.iter().enumerate().map(|(i,&variables)|
            Component{id:PolyId::Segment(i as u32),variables}).collect();
        let tables:Vec<_>=variables.iter().map(|&n| {
            let bits:Vec<u8>=(0..1<<n).map(|_|(random(&mut seed).lo.0&1) as u8).collect();
            Arc::new(BitTab::from_bytes(&bits))
        }).collect();
        let mut requests=Vec::new();
        for (c,table) in components.iter().zip(&tables) {
            for _ in 0..3 {
                let point:Vec<_>=(0..c.variables).map(|_|random(&mut seed)).collect();
                requests.push(VirtualClaim{poly:c.id,value:eval(table,&point),point});
            }
        }
        let (proof,pc)=batch::prove(&mut Transcript::new("virtual-batch-properties"),
            &components,&requests,&tables).unwrap();
        let vc=batch::verify(&mut Transcript::new("virtual-batch-properties"),
            &components,&requests,&proof).unwrap();
        assert!(authenticated(&components,&tables,&vc));
        assert!(pc.iter().zip(&vc).all(|(a,b)|a.poly==b.poly&&a.point==b.point&&a.value==b.value));
        for a in &vc { for b in &vc {
            let prefix=a.point.len().min(b.point.len());
            assert_eq!(a.point[..prefix],b.point[..prefix]);
        } }
        let accepts=|qs:&[VirtualClaim],pf:&batch::BatchProof|batch::verify(
            &mut Transcript::new("virtual-batch-properties"),&components,qs,pf)
            .map(|cs|authenticated(&components,&tables,&cs)).unwrap_or(false);
        for index in 0..requests.len() {
            let mut changed=requests.clone();changed[index].value=changed[index].value+F::ONE;
            assert!(!accepts(&changed,&proof));
        }
        for round in 0..proof.rounds.len() {
            for coefficient in 0..3 {
                let mut changed=proof.clone();changed.rounds[round][coefficient]=changed.rounds[round][coefficient]+random(&mut seed);
                assert!(!accepts(&requests,&changed));
            }
        }
        for index in 0..proof.values.len() {
            let mut changed=proof.clone();changed.values[index]=changed.values[index]+random(&mut seed);
            assert!(!accepts(&requests,&changed));
        }
        let mut changed=proof.clone();changed.values.pop();assert!(!accepts(&requests,&changed));
        let mut missing=requests.clone();missing.retain(|q|q.poly!=components[0].id);
        assert!(batch::verify(&mut Transcript::new("virtual-batch-properties"),&components,&missing,&proof).is_err());
        let mut conflict=requests.clone();let mut q=conflict[0].clone();q.value=q.value+F::ONE;conflict.push(q);
        assert!(batch::verify(&mut Transcript::new("virtual-batch-properties"),&components,&conflict,&proof).is_err());
    }
}

#[test]
fn batched_virtual_state_requests_close_only_on_direct_increments() {
    use marith::layout::SegId;
    use mprove::virtual_state::{self as state,StateRequest};
    let (log_t,width,initial)=(3u32,13u32,19u128);
    let increments=[1,4,16,64,256,1024,4096,8191];
    let mut incoming=Vec::new();let mut outgoing=Vec::new();let mut current=initial;
    for &delta in &increments {incoming.push(current);current^=delta;outgoing.push(current);}
    let columns=width.next_power_of_two().trailing_zeros() as usize;
    let components:Vec<_>=[SegId::StateIn,SegId::StateOut].iter().map(|id|
        Component{id:PolyId::Segment(id.code()),variables:log_t as usize+columns}).collect();
    // The batch has the same row-first coordinate convention as VS.
    let tables:Vec<_>=[incoming,outgoing].iter().map(|words| {
        let mut bits=BitTab::zeroed((1usize<<log_t)*(1usize<<columns));
        for col in 0..width as usize {for (row,&word) in words.iter().enumerate() {
            if (word>>col)&1==1 {bits.set_bit(row|(col<<log_t));}
        }}Arc::new(bits)
    }).collect();
    let mut seed=123456;
    let mut requests=Vec::new();
    for (c,table) in components.iter().zip(&tables) {for _ in 0..3 {
        let point:Vec<_>=(0..c.variables).map(|_|random(&mut seed)).collect();
        requests.push(VirtualClaim{poly:c.id,value:eval(table,&point),point});
    }}
    let mut tp=Transcript::new("virtual-state-composition");
    let (bp,qs)=batch::prove(&mut tp,&components,&requests,&tables).unwrap();
    let state_requests=|qs:Vec<VirtualClaim>|qs.into_iter().map(|q|StateRequest{
        output:q.poly==PolyId::Segment(SegId::StateOut.code()),value:q.value,
        point:q.point[log_t as usize..].iter().chain(&q.point[..log_t as usize]).copied().collect()
    }).collect::<Vec<_>>();
    let (sp,pc)=state::prove(&mut tp,log_t,width,initial,&increments,&state_requests(qs)).unwrap();
    let mut tv=Transcript::new("virtual-state-composition");
    let qs=batch::verify(&mut tv,&components,&requests,&bp).unwrap();
    let vc=state::verify(&mut tv,log_t,width,initial,&state_requests(qs),&sp).unwrap();
    assert_eq!(pc,vc);
    let mut direct=BitTab::zeroed((1usize<<log_t)*(1usize<<columns));
    for (row,&word) in increments.iter().enumerate() {for col in 0..width as usize {
        if (word>>col)&1==1 {direct.set_bit(col|(row<<columns));}
    }}
    for (code,point,value) in vc {assert_eq!(code,SegId::IncState.code());assert_eq!(value,eval(&direct,&point));}
    assert_eq!(tp.challenge_field256(mhash::dom::VS_INNER),tv.challenge_field256(mhash::dom::VS_INNER));
}
