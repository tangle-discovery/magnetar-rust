//! Bound native VS stage comparison. No PCS/proving-rate/security claim.
use mprove::protocol3;
use mfield::{K,tower256::F256};
use mhash::{Transcript,dom};
use std::time::Instant;
fn start()->Transcript {Transcript::new("Magnetar/virtual/engine-s6/paired/v1")}
fn main(){
 let args:Vec<_>=std::env::args().collect();assert_eq!(args.len(),5);
 let program=mvm::elf::load(&std::fs::read(&args[1]).unwrap()).unwrap();
 let input:[u8;32]=std::fs::read(&args[2]).unwrap().try_into().unwrap();
 let cycles:u64=args[3].parse().unwrap();let out=&args[4];
 let build=Instant::now();
 let expansion=mvm::virt::expand(&program).unwrap();
 let records=protocol3::run_guest(&program,&expansion,input,cycles).unwrap();
 let retired=records.last().unwrap().retired;
 let nonhalted=records.iter().filter(|r|!r.halted).count();
 let sys=protocol3::build_vs_with_records(&program,&records,&input).unwrap();drop(records);
 let build_seconds=build.elapsed().as_secs_f64();
 mfield::field_counter::snapshot("build_trace_witness");let mut tp=start();let proving=Instant::now();
 let (proof,_)=protocol3::prove_vs(&sys,&input,&mut tp).unwrap();
 let prove_seconds=proving.elapsed().as_secs_f64();mfield::field_counter::snapshot("prove_vs");
 let mut tv=start();let checking=Instant::now();
 let claims=protocol3::verify_vs(sys.a_rom,sys.log_t,&input,&proof,&mut tv).unwrap();
 let verify_seconds=checking.elapsed().as_secs_f64();
 assert_eq!(tp.challenge_field256(dom::PCS),tv.challenge_field256(dom::PCS));
 mfield::field_counter::snapshot("verify_vs");let bytes=protocol3::vs_proof_to_bytes(&proof);std::fs::write(format!("{out}.vs.bin"),&bytes).unwrap();
 let mut claim_bytes=Vec::new();
 for claim in &claims {
  let code=match claim.poly{mpoly::PolyId::Segment(c)=>c,_=>panic!()};
  claim_bytes.extend_from_slice(&code.to_le_bytes());claim_bytes.extend_from_slice(&(claim.point.len() as u32).to_le_bytes());
  for x in claim.point.iter().chain([&claim.value]){claim_bytes.extend_from_slice(&x.canonical_bytes());}
 }
 std::fs::write(format!("{out}.claims.bin"),claim_bytes).unwrap();
 // Every control is checked cryptographically after the measured interval.
 let high=F256{lo:K::ZERO,hi:K::ONE};
 let mut bad=proof.clone();bad.outer[0][0][0]=bad.outer[0][0][0]+high;
 assert!(protocol3::verify_vs(sys.a_rom,sys.log_t,&input,&bad,&mut start()).is_err());
 let mut bad=proof.clone();bad.inner[0][0]=bad.inner[0][0]+high;
 assert!(protocol3::verify_vs(sys.a_rom,sys.log_t,&input,&bad,&mut start()).is_err());
 let mut bad=proof.clone();bad.v_seg[0]=bad.v_seg[0]+high;
 assert!(protocol3::verify_vs(sys.a_rom,sys.log_t,&input,&bad,&mut start()).is_err());
 let mut bad=proof.clone();bad.v_w=bad.v_w+high;
 assert!(protocol3::verify_vs(sys.a_rom,sys.log_t,&input,&bad,&mut start()).is_err());
 mfield::field_counter::snapshot("rejection_controls");let metadata=format!("{{\"requested_cycles\":{},\"retired\":{},\"nonhalted_virtual_rows\":{},\"padded_rows\":{},\"log_t\":{},\"witness_columns\":{},\"a_rom\":{},\"build_seconds\":{},\"prove_vs_seconds\":{},\"verify_vs_seconds\":{},\"vs_bytes\":{},\"claim_count\":{},\"rejection_controls\":4,\"established_bits\":0,\"scope\":\"VS stage only; other protocols and PCS excluded\"}}\n",
 cycles,retired,nonhalted,1usize<<sys.log_t,sys.log_t,sys.w_rows.w_vars(),sys.a_rom,build_seconds,prove_seconds,verify_seconds,bytes.len(),claims.len());
 std::fs::write(format!("{out}.json"),metadata).unwrap();
 mfield::field_counter::snapshot("cli_exit");println!("VS_ENGINE_NATIVE_PASS padded_rows={} retired={} prove_seconds={} controls=4",1usize<<sys.log_t,retired,prove_seconds);
}
