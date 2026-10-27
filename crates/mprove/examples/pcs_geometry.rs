//! Trace-bound PCS geometry without building constraints or producing a proof.
fn hex(b:&[u8])->String {b.iter().map(|v|format!("{v:02x}")).collect()}
fn main() {
    let a:Vec<String>=std::env::args().collect();
    let bytes=std::fs::read(&a[1]).unwrap();
    let seed: [u8;32]=std::fs::read(&a[2]).unwrap().try_into().unwrap();
    let budget:u64=a[3].parse().unwrap();
    let prog=mvm::elf::load(&bytes).unwrap();
    let exp=mvm::virt::expand(&prog).unwrap();
    let (records,out)=mprove::protocol3::run_guest_with_end(&prog,&exp,seed,budget).unwrap();
    let first_halt=records.iter().position(|r|r.halted).unwrap();
    let retired=records[first_halt].retired;
    let lt=records.len().trailing_zeros();
    let lq=out.len().max(1).next_power_of_two().trailing_zeros();
    let extra=mprove::c3::stage_extra_lens(lt,lq,exp.a_rom);
    let (ml,_,l)=mprove::pcs::mosaic_layout_for(exp.a_rom,lt,&extra).unwrap();
    let p=mpcs::params::params_for_log_len((l-7) as u32);
    println!("elf_sha256={} seed_sha256={} requested_cycles={budget} retired={retired} virtual_nonhalt={first_halt} padded_T={} a_rom={} output_bytes={} output_hex={} mosaic_l={l} packed_n={} packed_elements={} components={} dims={:?}",hex(&mhash::sha256(&bytes)),hex(&mhash::sha256(&seed)),records.len(),exp.a_rom,out.len(),hex(&out),l-7,1u64<<(l-7),ml.n_components(),p.dims);
    for i in 0..ml.n_components() {println!("component={i} log_len={} block_start={}",ml.log_len(i),ml.block_start(i));}
}
