//! Independent native mapping review of exact root state_continuity@1de9f93.
#[path = "continuity-root-1de9f93.rs"]
mod continuity;
use marith::layout::{Layout, SegId};
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mpoly::{PolyId, VirtualClaim};
use mprove::pcs::{build_g_direct, mosaic_layout_for, open_prepared_pcs, prepare_pcs, verify_pcs_after_commit};
use mspartan::WitnessBits;

fn pcs_point(point: &[F256], log_t: usize) -> Vec<F256> {
    [point[log_t..].to_vec(), point[..log_t].to_vec()].concat()
}
fn component(g: &[K], ml: &mpcs::mosaic::MosaicLayout, i: usize) -> Vec<K> {
    (ml.block_start(i)..ml.block_start(i) + (1usize << ml.log_len(i)))
        .map(|j| K((g[j >> 7].0 >> (j & 127)) & 1)).collect()
}
fn fixture(a_rom:u32, log_t:u32) -> (WitnessBits, Vec<u128>, Vec<u128>, u128) {
    let layout=Layout::new(a_rom,30,log_t);
    let width=a_rom+33;
    let mask=(1u128<<width)-1;
    let initial=((1u128<<a_rom)-1).min(19);
    let count=1usize<<log_t;
    let outs:Vec<_>=(0..count).map(|u| {
        let x=(u as u128+1).wrapping_mul(0x9e3779b97f4a7c15);
        (x ^ x.rotate_left(19)) & mask
    }).collect();
    let mut ins=vec![initial]; ins.extend_from_slice(&outs[..count-1]);
    let mut rows=vec![vec![0u8;layout.total_cols() as usize];count];
    for (segment,words) in [(SegId::StateIn,&ins),(SegId::StateOut,&outs)] {
        assert_eq!(layout.alloc_width(segment),64);
        for (u,&word) in words.iter().enumerate() {
            for bit in 0..width as usize { rows[u][layout.col_base(segment) as usize+bit]=((word>>bit)&1) as u8; }
        }
    }
    (WitnessBits::from_bits(&rows,layout.total_cols() as usize),ins,outs,initial)
}
fn prefix(cm:&[u8;32])->Transcript {
    let mut ts=Transcript::new("pcs-continuity-mapping-audit");
    ts.absorb_bytes(dom::PCS,cm); ts
}
fn main() {
    let mut cases=0; let mut raw_mismatches=0;
    for a_rom in [1,3,6,17,30] {
        for log_t in [0,1,2,5,6,7] {
            let (w,ins,outs,initial)=fixture(a_rom,log_t);
            let (ml,expected_codes,_)=mosaic_layout_for(a_rom,log_t,&[]).unwrap();
            let (g,codes)=build_g_direct(&w,a_rom,log_t,vec![],&ml).unwrap();
            assert_eq!(codes,expected_codes);
            let mut tp=Transcript::new("mapping-shapes");
            let (pf,cs)=continuity::prove(&mut tp,a_rom+33,initial,&ins,&outs).unwrap();
            let pf=continuity::StateContinuityProof::from_bytes(&pf.to_bytes(),log_t).unwrap();
            let vc=continuity::verify(&mut Transcript::new("mapping-shapes"),log_t,a_rom+33,initial,&pf).unwrap();
            assert_eq!(cs,vc);
            for (code,point,value) in cs {
                assert_eq!(point.len(),log_t as usize+6);
                assert!(point.iter().any(|v|v.hi!=K::ZERO));
                let matches:Vec<_>=codes.iter().enumerate().filter(|(_,c)|**c==code).map(|(i,_)|i).collect();
                assert_eq!(matches.len(),1,"state segment must be one pinned subcube");
                let table=component(&g,&ml,matches[0]);
                assert_eq!(mpoly::mle_eval256(&table,&pcs_point(&point,log_t as usize)),value,
                    "swapped state-continuity point matches packed G");
                if mpoly::mle_eval256(&table,&point)!=value { raw_mismatches+=1; }
            }
            cases+=1;
        }
    }
    assert!(raw_mismatches>0,"unadapted-point negative control must fail");
    // A full native PCS opening of the two mapped claims, plus honest base
    // component claims to cover the entire mosaic. No C3 integration is implied.
    let a_rom=6;let log_t=3;
    let (w,ins,outs,initial)=fixture(a_rom,log_t);
    let (ml,codes,_)=mosaic_layout_for(a_rom,log_t,&[]).unwrap();
    let (g,_)=build_g_direct(&w,a_rom,log_t,vec![],&ml).unwrap();
    let mut points=Transcript::new("base-claim-oracle");
    let base:Vec<_>=codes.iter().enumerate().map(|(i,&code)| {
        let p:Vec<_>=(0..ml.log_len(i)).map(|_|points.challenge_field256(dom::MOSAIC)).collect();
        let n=ml.log_len(i)-log_t as usize;
        VirtualClaim {poly:PolyId::Segment(code),point:[p[n..].to_vec(),p[..n].to_vec()].concat(),
            value:mpoly::mle_eval256(&component(&g,&ml,i),&p)}
    }).collect();
    let prepared=prepare_pcs(&w,a_rom,log_t,vec![]).unwrap();let cm=prepared.cm_g;
    let mut tp=prefix(&cm);
    let (pf,raw)=continuity::prove(&mut tp,a_rom+33,initial,&ins,&outs).unwrap();
    let mapped:Vec<_>=raw.iter().map(|(c,p,v)|(*c,pcs_point(p,log_t as usize),*v)).collect();
    let proof=open_prepared_pcs(prepared,&base,&mapped,&mut tp).unwrap();
    let mut tv=prefix(&cm);
    let vc=continuity::verify(&mut tv,log_t,a_rom+33,initial,&pf).unwrap();
    let mapped_v:Vec<_>=vc.iter().map(|(c,p,v)|(*c,pcs_point(p,log_t as usize),*v)).collect();
    verify_pcs_after_commit(a_rom,log_t,&[],&base,&mapped_v,&proof,&mut tv).unwrap();
    assert_eq!(tp.challenge_field256(dom::PCS),tv.challenge_field256(dom::PCS));
    let mut tv=prefix(&cm);
    let raw=continuity::verify(&mut tv,log_t,a_rom+33,initial,&pf).unwrap();
    assert!(verify_pcs_after_commit(a_rom,log_t,&[],&base,&raw,&proof,&mut tv).is_err());
    println!("STATE_CONTINUITY_PCS_MAPPING_PASS cases={cases} component_claims={} unadapted_mismatches={raw_mismatches} full_prepared_open=1 unadapted_verifier_rejected=1 width=a_rom+33 initial=trusted_entry_only",cases*2);
}
