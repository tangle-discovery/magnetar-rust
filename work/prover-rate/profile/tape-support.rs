// Count actual tape emission support from unchanged native execution records.
fn main(){
 let a:Vec<String>=std::env::args().collect();
 let prog=mvm::elf::load(&std::fs::read(&a[1]).unwrap()).unwrap();
 let seed:[u8;32]=std::fs::read(&a[2]).unwrap().try_into().unwrap();
 let exp=mvm::virt::expand(&prog).unwrap();
 let (records,out)=mprove::protocol3::run_guest_with_end(&prog,&exp,seed,1<<20).unwrap();
 let emits:Vec<_>=records.iter().enumerate().filter(|(_,r)|r.tape_len>0).map(|(i,r)|[i as u64,r.tape_len as u64,r.tape_val]).collect();
 assert_eq!(records.len(),1<<20);
 assert_eq!(emits.iter().map(|e|e[1]).sum::<u64>(),out.len() as u64);
 println!("{{\"emission_rows\":{:?},\"output_bytes\":{},\"nonzero_length_rows\":{},\"S2_router_driver_support_points\":{},\"S3_support_times_free_bytebits\":{}}}",emits,out.len(),emits.len(),out.len(),out.len()*8);
}
