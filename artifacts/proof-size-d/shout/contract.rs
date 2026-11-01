//! Independent contract instrument for the existing public Shout/PCS APIs.
//! Synthetic Boolean tables test the seam, not RV64I or extraction security.
use mfield::{K, tower256::F256};
use mhash::{dom, transcript::Transcript};
use mprove::{memstages as sh, pcs};
use mpoly::{PolyId, VirtualClaim};
mod endpoint_bridge;

type Claim = (u32, Vec<F256>, F256);
type RomClaim = (Vec<F256>, F256);

// Independent dense MLE: direct Boolean-cube interpolation, no production fold.
fn eval(bits: &[u8], point: &[F256]) -> F256 {
    assert_eq!(bits.len(), 1usize << point.len());
    bits.iter().enumerate().filter(|(_, b)| **b != 0).fold(F256::ZERO, |s, (i, b)| {
        assert_eq!(*b, 1);
        s + point.iter().enumerate().fold(F256::ONE, |w, (j, r)| {
            w * if i >> j & 1 == 1 { *r } else { F256::ONE + *r }
        })
    })
}
fn discharge(lt: usize, support: &[u64], pc: &[u8], fetch: &[u8], rom: &[u8],
             cls: &[Claim], rcls: &[RomClaim], pc_code: u32, fetch_code: u32) -> bool {
    let oh: Vec<u8> = (0..1usize << (lt + 2)).map(|i| support.contains(&(i as u64)) as u8).collect();
    for (code, p, v) in cls {
        let (bits, p) = if *code == sh::AUX_OHF { (&oh[..], p.clone()) }
        else {
            let k = p.len() - lt;
            let mut q = p[k..].to_vec(); q.extend_from_slice(&p[..k]);
            (if *code == pc_code { pc } else { assert_eq!(*code, fetch_code); fetch }, q)
        };
        if eval(bits, &p) != *v { return false; }
    }
    rcls.iter().all(|(p,v)| eval(rom, p) == *v)
}
fn local_cases() {
    let st = sh::ShoutStage::new(1, 2, 2);
    let rom = [1,1,1,0,0,0,0,1];
    for seed in 0..4 {
        // All 16 address masks, at both cycles, includes 0/2/3/4-hot.
        for mask in 0u32..16 {
            let support: Vec<u64> = (0..8).filter(|i| mask >> (i/2) & 1 == 1).collect();
            // Set claims to the XOR aggregate: odd multihot would pass parity alone.
            let addr = (0..4).filter(|m| mask >> m & 1 == 1).fold(0, |a,m| a^m);
            let pc = [(addr&1) as u8,(addr&1) as u8,((addr>>1)&1) as u8,((addr>>1)&1) as u8];
            let fv: Vec<u8> = (0..2).map(|b| (0..4).filter(|m| mask >> m & 1 == 1).fold(0, |v,m| v^rom[m+(b<<2)])).collect();
            let fetch = [fv[0],fv[0],fv[1],fv[1]];
            let label = format!("shout-d-local-{seed}");
            let mut tp = Transcript::new(&label);
            let (proof,cp,rp) = sh::prove_shout(&st,&fetch,&pc,&support,&rom,5,1,6,1,&mut tp).unwrap();
            let wire = sh::shout_stage_to_bytes(&proof);
            let proof = sh::shout_stage_from_bytes(&wire).unwrap();
            let verified = sh::verify_shout(&st,1,1,6,5,3,&proof,&mut Transcript::new(&label));
            let accepts = match verified {
                Ok((cv,rv)) => { assert_eq!(cp,cv);assert_eq!(rp,rv); discharge(1,&support,&pc,&fetch,&rom,&cv,&rv,6,5) },
                Err(_) => false,
            };
            assert_eq!(accepts,mask.count_ones()==1,"seed={seed} mask={mask}");
        }
    }
    println!("LOCAL_EXACT_ONE_PASS honest=16 reject=48 masks=16 transcript_seeds=4");
    let support=[6u64,7]; let pc=[1u8;4]; let fetch=[0,0,1,1];
    let mut tp=Transcript::new("shout-d-terminal");
    let (proof,_,_)=sh::prove_shout(&st,&fetch,&pc,&support,&rom,5,1,6,1,&mut tp).unwrap();
    let (cls,rcls)=sh::verify_shout(&st,1,1,6,5,3,&proof,&mut Transcript::new("shout-d-terminal")).unwrap();
    assert!(discharge(1,&support,&pc,&fetch,&rom,&cls,&rcls,6,5));
    assert!(cls.iter().flat_map(|(_,p,_)|p).any(|x|x.hi != K::ZERO));
    let mut changed_fetch=fetch; changed_fetch[0]^=1;
    let mut changed_pc=pc; changed_pc[0]^=1;
    let mut changed_rom=rom; changed_rom[3]^=1;
    assert!(!discharge(1,&support,&pc,&changed_fetch,&rom,&cls,&rcls,6,5));
    assert!(!discharge(1,&support,&changed_pc,&fetch,&rom,&cls,&rcls,6,5));
    assert!(!discharge(1,&support,&pc,&fetch,&changed_rom,&cls,&rcls,6,5));
    println!("TERMINAL_ORACLE_PASS changed_fetch=reject changed_pc=reject changed_table=reject full_tower=yes");
}

fn prefix(cm: &[u8;32], rom: &[u8;32]) -> Transcript {
    let mut t=Transcript::new("shout-d-common-pcs-contract");
    t.absorb_bytes(dom::PROOF_INIT,b"synthetic boolean seam, lt1 la2 width218");
    t.absorb_bytes(dom::PROOF_INIT,rom); t.absorb_bytes(dom::PCS,cm); t
}
fn common_pcs() {
    let (a,lt)=(2u32,1u32); let t=1usize<<lt;
    let layout=marith::layout::Layout::new(a,30,lt);
    let pc_code=marith::layout::SegId::Pc.code(); let fetch_code=marith::layout::SegId::Fetch.code();
    let ps=layout.segs.iter().find(|s|s.id==marith::layout::SegId::Pc).unwrap();
    let fs=layout.segs.iter().find(|s|s.id==marith::layout::SegId::Fetch).unwrap();
    let width=mvm::rom::RomRow::width_bits(a);
    let st=sh::ShoutStage::new(lt,a,width as u32);
    let mut rom=vec![0u8; (1usize<<(a as usize+st.lw)).max(8192)];
    for b in 0..width as usize { for m in 0..4 { rom[m+(b<<2)]=((m+b+b/3)&1) as u8; } }
    let mut rows=vec![vec![0;layout.total_cols() as usize];t];
    for u in 0..t {
        for b in 0..a as usize { rows[u][ps.base as usize+b]=1; }
        for b in 0..width as usize { rows[u][fs.base as usize+b]=rom[3+(b<<2)]; }
    }
    let w=mspartan::WitnessBits::from_bits(&rows,layout.total_cols() as usize);
    let (fetch,pc)=sh::shout_witness_bits(&w,a,lt,ps.base as usize,fs.base as usize);
    let support=sh::build_ohf_support(&pc,a,lt);
    let extras=|| vec![(sh::AUX_OHF,pcs::ExtraTab::Ohf{sup:support.clone(),log_len:(a+lt) as usize})];
    let prepared=pcs::prepare_pcs(&w,a,lt,extras()).unwrap(); let cm=prepared.cm_g;
    let (comps,codes)=pcs::g_components(&rows,a,lt,extras()).unwrap();
    let rom_log=rom.len().trailing_zeros();
    let params=mpcs::params::params_for_log_len_lagrange(rom_log-7);
    let (cm_rom,_)=mpcs::commit::commit(&mpcs::ringswitch::pack_bits(&rom),&params);
    let mut tp=prefix(&cm,&cm_rom);
    // Complete each committed segment's PCS contract. These are test endpoints,
    // not a claim that the synthetic rows satisfy Virtual Spartan's R1CS.
    let mut vs=vec![];
    for (bits,code) in comps.iter().zip(&codes).take(comps.len()-1) {
        let p:Vec<_>=(0..bits.len().trailing_zeros()).map(|_|tp.challenge_field256(dom::MOSAIC)).collect();
        let k=p.len()-lt as usize; let mut q=p[k..].to_vec();q.extend_from_slice(&p[..k]);
        vs.push(VirtualClaim{poly:PolyId::Segment(*code),point:q,value:eval(bits,&p)});
    }
    let replay=||{
        let mut ts=prefix(&cm,&cm_rom);
        for bits in comps.iter().take(comps.len()-1) { for _ in 0..bits.len().trailing_zeros() {ts.challenge_field256(dom::MOSAIC);} }
        ts
    };
    let (sp,mut stage,mut rcls)=sh::prove_shout(&st,&fetch,&pc,&support,&rom,fetch_code,st.lw,pc_code,1,&mut tp).unwrap();
    let mut tv=replay(); let (cv,rv)=sh::verify_shout(&st,1,st.lw,pc_code,fetch_code,rom_log as usize,&sp,&mut tv).unwrap();
    assert_eq!(cv,stage); assert_eq!(rv,rcls);
    assert!(discharge(lt as usize,&support,&pc,&fetch,&rom[..1usize<<(a as usize+st.lw)],&cv,&rv,pc_code,fetch_code));
    let fetch_i=vs.iter().position(|c|c.poly==PolyId::Segment(fetch_code)).unwrap();
    let consumer=&vs[fetch_i];
    let mut endpoint=consumer.point[lt as usize..].to_vec();endpoint.extend_from_slice(&consumer.point[..lt as usize]);
    let logical_rom=&rom[..1usize<<(a as usize+st.lw)];
    // Feed exactly the synthetic VS Fetch endpoint into the diagnostic bridge.
    let bridge=endpoint_bridge::prove(lt as usize,a as usize,st.lw,&endpoint,consumer.value,&support,logical_rom,&mut tp);
    let outputs=endpoint_bridge::verify(lt as usize,a as usize,st.lw,&endpoint,consumer.value,&bridge,&mut tv).unwrap();
    for (code,p,v) in outputs {if code==999 {rcls.push((p,v));} else {stage.push((code,p,v));}}
    let pre_bridge=|| { let mut x=replay(); sh::verify_shout(&st,1,st.lw,pc_code,fetch_code,rom_log as usize,&sp,&mut x).unwrap(); x };
    for (name,point,value) in [("value",endpoint.clone(),consumer.value+F256::ONE),
        ("point",{let mut p=endpoint.clone();p[0]=p[0]+F256::ONE;p},consumer.value)] {
        assert!(endpoint_bridge::verify(lt as usize,a as usize,st.lw,&point,value,&bridge,&mut pre_bridge()).is_err());
        println!("DIAGNOSTIC_VIRTUAL_BRIDGE_REJECT changed_consumer_{name}");
    }
    let false_value=consumer.value+F256::ONE;
    let false_bridge=endpoint_bridge::prove(lt as usize,a as usize,st.lw,&endpoint,false_value,&support,logical_rom,&mut pre_bridge());
    assert!(endpoint_bridge::verify(lt as usize,a as usize,st.lw,&endpoint,false_value,&false_bridge,&mut pre_bridge()).is_err());
    println!("DIAGNOSTIC_VIRTUAL_BRIDGE_PASS honest=accept recomputed_false_endpoint=reject production_integration=no");
    let pre_open=|| {let mut x=pre_bridge(); endpoint_bridge::verify(lt as usize,a as usize,st.lw,&endpoint,consumer.value,&bridge,&mut x).unwrap();x};
    let opening=pcs::open_prepared_pcs(prepared,&vs,&stage,&mut tp).unwrap();
    let lens=[(sh::AUX_OHF,(a+lt) as usize)];
    pcs::verify_pcs_after_commit(a,lt,&lens,&vs,&stage,&opening,&mut tv).unwrap();
    assert_eq!(tp.challenge_field256(dom::PCS),tv.challenge_field256(dom::PCS));
    // Keep the ROM opening's starting state identical after the diagnostic draw.
    let before_rom=|| { let mut x=pre_open(); pcs::verify_pcs_after_commit(a,lt,&lens,&vs,&stage,&opening,&mut x).unwrap(); x.challenge_field256(dom::PCS); x };
    let (ro,root)=pcs::open_bit_table_claims(&rom,&rcls,rom_log-7,&mut tp).unwrap();
    assert_eq!(root,cm_rom);
    pcs::verify_bit_table_claims(&rcls,&cm_rom,&ro,rom_log-7,&mut tv).unwrap();
    println!("COMMON_PCS_HONEST_PASS slots={} shout_claims={} rom_claims={}",vs.len(),stage.len(),rcls.len());
    for (name,which) in [("ohf",sh::AUX_OHF),("pc",pc_code),("fetch",fetch_code)] {
        let mut bad=stage.clone(); let c=bad.iter_mut().find(|c|c.0==which).unwrap();c.2=c.2+F256::ONE;
        assert!(pcs::verify_pcs_after_commit(a,lt,&lens,&vs,&bad,&opening,&mut pre_open()).is_err());
        println!("COMMON_PCS_REJECT changed_{name}_endpoint");
    }
    let mut bad_vs=vs.clone();bad_vs[fetch_i].value=bad_vs[fetch_i].value+F256::ONE;
    assert!(pcs::verify_pcs_after_commit(a,lt,&lens,&bad_vs,&stage,&opening,&mut pre_open()).is_err());
    println!("COMMON_PCS_REJECT changed_consumer_value");
    let mut bad_vs=vs.clone();bad_vs[fetch_i].point[0]=bad_vs[fetch_i].point[0]+F256::ONE;
    assert!(pcs::verify_pcs_after_commit(a,lt,&lens,&bad_vs,&stage,&opening,&mut pre_open()).is_err());
    println!("COMMON_PCS_REJECT changed_consumer_point");
    let mut bad_vs=vs.clone();bad_vs[fetch_i].poly=PolyId::Segment(999999);
    assert!(pcs::verify_pcs_after_commit(a,lt,&lens,&bad_vs,&stage,&opening,&mut pre_open()).is_err());
    println!("COMMON_PCS_REJECT changed_consumer_code");
    let mut bad_r=rcls.clone();bad_r[0].1=bad_r[0].1+F256::ONE;
    assert!(pcs::verify_bit_table_claims(&bad_r,&cm_rom,&ro,rom_log-7,&mut before_rom()).is_err());
    let mut changed_rom=rom.clone();changed_rom[3]^=1;
    let (changed_root,_)=mpcs::commit::commit(&mpcs::ringswitch::pack_bits(&changed_rom),&params);
    assert_ne!(cm_rom,changed_root);
    assert!(pcs::verify_bit_table_claims(&rcls,&changed_root,&ro,rom_log-7,&mut before_rom()).is_err());
    println!("ROM_PCS_REJECT changed_lookup_value changed_preprocessed_table");
    // Ruler calibration: dropping an evaluation is outside a PCS contract.
    // The production API has no inventory of which consumers must be present.
    // Composition must supply that inventory before virtual commitments go away.
    let _=sp;
    println!("VIRTUAL_CONSUMER_STATUS current_contract=committed_endpoint future_uncommitted_consumer=unimplemented");
}
fn main(){ local_cases(); common_pcs(); println!("SHOUT_D_COMPOSITION_CONTRACT_PASS"); }
