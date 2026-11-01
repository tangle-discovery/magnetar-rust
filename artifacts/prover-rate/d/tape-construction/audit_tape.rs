//! Source-derived codec and sumcheck schedule accounting for real C3 proofs.
use mprove::{c3,memstages};
fn main(){
 let args:Vec<String>=std::env::args().collect();
 let bytes=std::fs::read(&args[1]).unwrap();
 let proof=c3::c3_from_bytes(&bytes).unwrap();
 let public=mprove::wire::PublicJson::from_json(&std::fs::read_to_string(&args[2]).unwrap()).unwrap();
 let out_len=public.output_hex.len()/2;
 let log_l2=out_len.max(1).next_power_of_two().trailing_zeros();
 let tape=memstages::tape_stage_from_bytes(&proof.tape_section).unwrap();
 print!("{{\"proof_bytes\":{},\"tape_bytes\":{},\"trace_rows\":{},\"retired\":{},\"request\":{},\"log_l2\":{},\"sumchecks\":[",bytes.len(),proof.tape_section.len(),1usize<<proof.log2_t,proof.retired,proof.requested_cycles,log_l2);
 for(i,(label,sc))in ["S1v","S1c","S1t","S2n","S3n","S4b","S4c","S6","S7"].into_iter().zip(&tape.scs).enumerate(){
  if i>0{print!(",");}
  print!("{{\"name\":\"{label}\",\"rounds\":{},\"coefficients\":{},\"sum_degree\":{},\"final_fields\":{}}}",sc.rounds.len(),sc.rounds.iter().map(Vec::len).sum::<usize>(),sc.rounds.iter().map(|p|p.len()-1).sum::<usize>(),sc.finals.len());
 }
 println!("],\"d4_bytes\":32}}");
}
