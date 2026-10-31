//! Independent small native seam experiment, importing exact immutable owner
//! sources. This is not a complete C3 proof or a production implementation.
pub use mprove::{protocol3, wire};
// Timing callbacks are crate-private in the owner source. This external test
// adapter supplies diagnostics only; no proof/hash/field operation is replaced.
pub mod c3 {
    pub fn tmark(label:&str) {eprintln!("[isolated-seam-marker] {label}");}
    pub fn rmark(_: &str) {}
}
#[path = "pcs-d6ce20b.rs"] mod pcs;
#[path = "state-continuity-1de9f93.rs"] mod sc;
use marith::layout::{Layout, SegId};
use mfield::tower256::F256;
use mfield::K;
use mhash::{dom, Transcript};
use mspartan::WitnessBits;

const A_ROM: u32 = 6;
const LOG_T: u32 = 4;
const WIDTH: u32 = A_ROM+33;
const TRUSTED_ENTRY: u128 = 17;

fn prefix(cm: &[u8;32]) -> Transcript {
    let mut ts=Transcript::new("independent-state-continuity-PCS-seam-v1");
    ts.absorb_bytes(dom::PCS,cm);
    ts
}
fn rows(ins:&[u128], outs:&[u128], layout:&Layout)->WitnessBits {
    let mut bits=vec![vec![0;layout.total_cols() as usize];ins.len()];
    for (id,words) in [(SegId::StateIn,ins),(SegId::StateOut,outs)] {
        let base=layout.col_base(id) as usize;
        for (i,&word) in words.iter().enumerate() {
            for c in 0..WIDTH as usize { bits[i][base+c]=((word>>c)&1) as u8; }
        }
    }
    WitnessBits::from_bits(&bits,layout.total_cols() as usize)
}
fn mapped(c:&sc::ComponentClaim)->sc::ComponentClaim {
    // Module coordinates [cycle,column] -> actual committed [column,cycle].
    let mut p=c.1[LOG_T as usize..].to_vec();
    p.extend_from_slice(&c.1[..LOG_T as usize]);
    (c.0,p,c.2)
}
fn complete(cs:&[sc::ComponentClaim], wrong_order:bool, omit:bool)->Vec<sc::ComponentClaim> {
    let (ml,codes,_)=pcs::mosaic_layout_for(A_ROM,LOG_T,&[]).unwrap();
    let mut all=Vec::new();
    let mut zero_control=None;
    for (i,&code) in codes.iter().enumerate() {
        if code==SegId::StateIn.code() || code==SegId::StateOut.code() {continue;}
        let claim=(code,vec![F256::ZERO;ml.log_len(i)],F256::ZERO);
        zero_control=Some(claim.clone());
        all.push(claim);
    }
    for (ordinal,c) in cs.iter().enumerate() {
        if omit {
            // Deliberately wrong caller: replace each required state claim by
            // TWO valid redundant zero claims, retaining the PCS count guard.
            let z=zero_control.clone().unwrap();
            let mut z2=z.clone();
            z2.1[ordinal]=F256::ONE;
            all.push(z);
            all.push(z2);
        } else {all.push(if wrong_order {c.clone()} else {mapped(c)});}
    }
    all
}
fn main() {
    let case=std::env::args().nth(1).expect("case required");
    let t=1usize<<LOG_T;
    let mut state=0x8192abce710392u128;
    let outs:Vec<u128>=(0..t).map(|_|{
        state^=state<<13;state^=state>>17;state^=state<<5;
        state&((1u128<<WIDTH)-1)
    }).collect();
    let prover_initial=if case=="wrong_initial" {TRUSTED_ENTRY^1} else {TRUSTED_ENTRY};
    let mut ins=vec![prover_initial];ins.extend_from_slice(&outs[..t-1]);
    let mut fixed_i=ins.clone();let mut fixed_o=outs.clone();
    if case=="broken_input" || case=="omitted_auth_control" {fixed_i[7]^=1;}
    if case=="broken_output" {fixed_o[7]^=1;}
    let layout=Layout::new(A_ROM,30,LOG_T);
    let w=rows(&fixed_i,&fixed_o,&layout);
    let prepared=pcs::prepare_pcs(&w,A_ROM,LOG_T,vec![]).unwrap();
    let cm=prepared.cm_g;
    // The source witness claims may differ from the authenticated fixed table.
    // This is a real false-opening attack at the caller/PCS seam.
    let mut tp=prefix(&cm);
    let (mut pf,pc)=sc::prove(&mut tp,WIDTH,prover_initial,&ins,&outs).unwrap();
    let codec=pf.to_bytes();
    assert_eq!(codec.len(),64+96*LOG_T as usize);
    assert!(pf.input_value.hi!=K::ZERO || pf.output_value.hi!=K::ZERO);
    let decoded=sc::StateContinuityProof::from_bytes(&codec,LOG_T).unwrap();
    assert_eq!(decoded.to_bytes(),codec);
    if case=="tamper_high_limb" {
        pf.input_value.hi=pf.input_value.hi.add(K::ONE);
    }
    let mut tv=prefix(&cm);
    let vc=sc::verify(&mut tv,LOG_T,WIDTH,TRUSTED_ENTRY,&pf);
    let module_ok=vc.is_ok();
    let mut pcs_ok=false;
    if let Ok(vc)=vc {
        assert_eq!(pc,vc);
        let wrong=case=="wrong_point_order";
        let omit=case=="omitted_auth_control";
        let pp=complete(&pc,wrong,omit);
        let vv=complete(&vc,wrong,omit);
        let opening=pcs::open_prepared_pcs(prepared,&[],&pp,&mut tp).unwrap();
        pcs_ok=pcs::verify_pcs_after_commit(A_ROM,LOG_T,&[],&[],&vv,&opening,&mut tv).is_ok();
    }
    // Separately ask the unchanged module prover to process the BROKEN fixed
    // trace; its sampled-relation guard must reject before a proof is emitted.
    let broken_direct_rejected=if case=="broken_input" || case=="broken_output" || case=="omitted_auth_control" {
        sc::prove(&mut prefix(&cm),WIDTH,TRUSTED_ENTRY,&fixed_i,&fixed_o).is_err()
    } else {false};
    let accepted=module_ok&&pcs_ok;
    println!("{{\"case\":\"{}\",\"a_rom\":{},\"width\":{},\"log_t\":{},\"trusted_entry\":{},\"module_ok\":{},\"pcs_ok\":{},\"accepted\":{},\"direct_broken_trace_rejected\":{},\"proof_bytes\":{},\"high_limbs_nonzero\":true}}",
        case,A_ROM,WIDTH,LOG_T,TRUSTED_ENTRY,module_ok,pcs_ok,accepted,broken_direct_rejected,codec.len());
}
