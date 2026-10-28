//! Read an existing C3 proof and count the actual public workload geometry.
//! It never proves and does not alter a production protocol.
use std::collections::BTreeMap;
fn run() -> Result<(), String> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 3 { return Err("usage: prover-rate-work-profile PROGRAM SEED PROOF".into()); }
    let bytes = std::fs::read(&args[0]).map_err(|e| e.to_string())?;
    let seed = std::fs::read(&args[1]).map_err(|e| e.to_string())?;
    let input: [u8; 32] = seed.try_into().map_err(|_| "seed must contain exactly32 bytes")?;
    let proof = mprove::c3::c3_from_bytes(&std::fs::read(&args[2]).map_err(|e| e.to_string())?)?;
    let prog = mvm::elf::load(&bytes).map_err(|e| e.to_string())?;
    let exp = mvm::virt::expand(&prog).map_err(|e| format!("{e:?}"))?;
    let (records, output) = mprove::protocol3::run_guest_with_end(&prog, &exp, input, 1u64 << proof.log2_t)?;
    // C3's wire decoder leaves output empty: the public instance carries it.
    if records.len() != 1usize << proof.log2_t { return Err(format!("execution rows {} differ from proof log_t {}",records.len(),proof.log2_t)); }
    let active = records.iter().take_while(|r| !r.halted).count();
    let log_l2 = output.len().max(2).next_power_of_two().trailing_zeros();
    let mut classes = BTreeMap::<u8, usize>::new();
    for record in records.iter().filter(|r| !r.halted) { *classes.entry(record.row.class).or_default() += 1; }
    println!("execution log_t={} retired={} virtual_active={active} padded={} halted={} output_bytes={} a_rom={} log_l2={log_l2} classes={classes:?}", proof.log2_t,proof.retired, records.len(),records.len()-active,output.len(),exp.a_rom);
    let q = 1u64 << proof.log2_t;
    let (dual, _, _) = mprove::protocol3::build_dual_relation(exp.a_rom, proof.log2_t)?;
    let w = dual.bin.base.w_vars as u64;
    println!("witness q={q} m={} w_vars={w} packed_w_bytes={} emit_byte_positions={} outer_rounds={} inner_rounds={}", dual.bin.base.m(),q*w.div_ceil(128)*16,q*w,proof.log2_t as usize+dual.bin.base.log_m,dual.bin.base.log_m);
    for (name, rel) in [("bin", &dual.bin), ("fld", &dual.fld)] {
        println!("relation name={name} nnz_a={} nnz_b={} nnz_c={}",rel.base.a.entries.len(),rel.base.b.entries.len(),rel.base.c.entries.len());
    }
    let extra = mprove::c3::stage_extra_lens(proof.log2_t,log_l2,exp.a_rom);
    let (layout, _, l) = mprove::pcs::mosaic_layout_for(exp.a_rom,proof.log2_t,&extra)?;
    let sum: u64 = (0..layout.n_components()).map(|i|1u64<<layout.log_len(i)).sum();
    let n = l as u32 - mpcs::ringswitch::PACK_VARS as u32;
    let params = mpcs::params::params_for_log_len(n);
    println!("mosaic components={} component_bits={sum} padded_bits={} l={l} packed_k_elements={} packed_bytes={} queries={} log_inv_rate={} dims={:?}", layout.n_components(),1u64<<l,1u64<<n,16u64<<n,params.queries,params.log_inv_rate,params.dims);
    for (i,(mu,nu)) in params.dims.iter().enumerate() {
        let leaves=1u64<<(*mu+params.log_inv_rate);
        println!("ligerito level={i} message_rows={} codeword_rows={leaves} columns={} query_rows={} full_merkle_nodes={} path_len={}",1u64<<*mu,1u64<<*nu,(params.queries as u64).min(leaves),2*leaves-1,*mu+params.log_inv_rate);
    }
    for (code,log_len) in extra { println!("aux code={code} log_len={log_len} bit_positions={}",1u64<<log_len); }
    println!("sections vs={} regs={} ram={} tape={} scan={} state={} shift={} store={} shout={} mosaic={}",proof.vs_section.len(),proof.regs_section.len(),proof.ram_section.len(),proof.tape_section.len(),proof.scan_section.len(),proof.state_section.len(),proof.shift_section.len(),proof.store_section.len(),proof.shout_section.len(),proof.mosaic_section.len());
    Ok(())
}
fn main() -> std::process::ExitCode { match run(){Ok(())=>std::process::ExitCode::SUCCESS,Err(e)=>{eprintln!("{e}");std::process::ExitCode::FAILURE}} }
