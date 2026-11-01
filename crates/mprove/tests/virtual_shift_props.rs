//! Caller-owned ShiftOut claims use the real sparse RouterShift engine.
use mfield::{tower256::F256 as F, K};
use mhash::Transcript;
use mprove::memwire_stages256 as router;

fn shifted(kind: usize, amount: usize, word: u64) -> u64 {
    match kind {
        1 => word.wrapping_shl(amount as u32),
        2 => word.wrapping_shr(amount as u32),
        3 => ((word as i64) >> amount) as u64,
        4 if amount == 0 => (word as u32 as i32 as i64) as u64,
        4 if amount < 32 => ((word as u32) >> amount) as u64,
        4 => 0,
        _ => 0,
    }
}
fn table(words: &[u64]) -> Vec<K> {
    (0..words.len()*64).map(|i| K(((words[i/64]>>(i%64))&1) as u128)).collect()
}
fn authenticated(checks: &router::ShiftChecks, source: &[u64], lanes: &[(u16,u16)]) -> bool {
    let rho=&checks.rho;
    let p:Vec<F>=rho[8..14].iter().chain(&rho[21..]).copied().collect();
    if mpoly::mle_eval256(&table(source),&p)!=checks.rs1v_claim { return false; }
    for lane in 0..16 {
        for (high,expected) in [(false,checks.hlo_lanes[lane]),(true,checks.hhi_lanes[lane])] {
            let vals:Vec<K>=lanes.iter().map(|&(lo,hi)| K((((if high {hi}else{lo})>>lane)&1) as u128)).collect();
            if mpoly::mle_eval256(&vals,&rho[21..])!=expected { return false; }
        }
    }
    true
}

#[test]
fn every_static_routing_consumes_external_full_field_query() {
    let n=9;
    let mut sources=vec![0u64;1<<n];
    let mut outputs=vec![0u64;1<<n];
    let mut lanes=vec![(0u16,0u16);1<<n];
    for kind in 1..=4 {
        for amount in 0..64 {
            let j=(kind-1)*64+amount;
            sources[j]=0x9182_7364_abcd_ef01u64.rotate_left((amount+kind) as u32);
            let (lo,hi)=router::lanes_pub(kind,amount);
            lanes[j]=(1<<lo,1<<hi);
            outputs[j]=shifted(kind,amount,sources[j]);
        }
    }
    // Non-shift cycles may have a nonzero source but must have zero output.
    for source in sources[256..].iter_mut() { *source=u64::MAX; }
    let mut tq=Transcript::new("independent-external-shift-query");
    let point:Vec<F>=(0..6+n).map(|_|tq.challenge_field256(mhash::dom::ROUTER)).collect();
    assert!(point.iter().all(|p|p.hi!=K::ZERO));
    let value=mpoly::mle_eval256(&table(&outputs),&point);
    let proof=router::shift_stage_prove_at(&mut Transcript::new("external-shift-consumer"),
        &sources,&lanes,n,&point,value).unwrap().proof;
    let checks=router::shift_stage_verify_at(&mut Transcript::new("external-shift-consumer"),
        n,&point,value,&proof).unwrap();
    assert!(authenticated(&checks,&sources,&lanes));
    assert_eq!(checks.r_o,point[..6]);assert_eq!(checks.r_j,point[6..]);
    assert!(router::shift_stage_prove_at(&mut Transcript::new("external-shift-consumer"),
        &sources,&lanes,n,&point,value+F::ONE).is_err());
    assert!(router::shift_stage_verify_at(&mut Transcript::new("external-shift-consumer"),
        n,&point,value+F::ONE,&proof).is_err());
    let mut changed_point=point.clone();changed_point[6]=changed_point[6]+F::ONE;
    let accepted=router::shift_stage_verify_at(&mut Transcript::new("external-shift-consumer"),
        n,&changed_point,value,&proof).map(|c|authenticated(&c,&sources,&lanes)).unwrap_or(false);
    assert!(!accepted,"the caller owns both point and value");
    let mut changed_sources=sources.clone();changed_sources[0]^=1;
    assert!(!authenticated(&checks,&changed_sources,&lanes));
    assert!(router::shift_stage_verify_at(&mut Transcript::new("external-shift-consumer"),
        n,&point[1..],value,&proof).is_err());
    // Every field message of this real reduction must affect verification
    // or its authenticated source/selector terminal claims.
    for index in 0..proof.n_messages() {
        let mut changed=proof.clone();assert!(changed.flip_message(index));
        let accepted=router::shift_stage_verify_at(&mut Transcript::new("external-shift-consumer"),
            n,&point,value,&changed).map(|c|authenticated(&c,&sources,&lanes)).unwrap_or(false);
        assert!(!accepted,"changed message {index}");
    }
}
