// Decode work/representation units from the exact native proof and parameters.
// These are counts of protocol objects/rounds, not arithmetic/hardware counters.
use mprove::memstages_stages::BoundSc;
fn bound_counts(v: &[&BoundSc]) -> (usize,usize) {
    (v.iter().map(|s|s.sc.rounds.len()).sum(), v.iter().map(|s|s.sc.rounds.iter().map(|r|r.0.len()).sum::<usize>()).sum())
}
fn twist(name:&str, bytes:&[u8]) {
    let p=mprove::memwire::twist_stage_from_bytes(bytes).unwrap();
    let mut scs:Vec<&BoundSc>=p.i2.iter().chain(std::iter::once(&p.i3)).chain(p.i1.iter()).collect();
    for seq in &p.onehot {for x in seq {scs.push(&x.sc);}}
    for seq in &p.nonempty {for x in seq {scs.push(x);}}
    for x in &p.bitbind {scs.push(&x.sc);}
    let (rounds,coeffs)=bound_counts(&scs);
    println!("\"{name}\":{{\"section_bytes\":{},\"sumchecks\":{},\"sumcheck_rounds\":{},\"round_coefficients\":{},\"protocol_message_fields\":{}}},",bytes.len(),scs.len(),rounds,coeffs,p.n_messages());
}
fn main(){
    let a:Vec<String>=std::env::args().collect();
    let b=std::fs::read(&a[1]).unwrap();
    let v=mprove::wire::Vk::from_bytes(&std::fs::read(&a[2]).unwrap()).unwrap();
    let p=mprove::c3::c3_from_bytes(&b).unwrap();
    let lq:u32=a[3].parse().unwrap();
    assert_eq!(p.log2_t,20); assert_eq!(p.retired,732652);
    println!("{{\"log2_t\":{},\"retired\":{},\"proof_bytes\":{},\"stages\":{{",p.log2_t,p.retired,b.len());
    let vs=mprove::protocol3::vs_proof_from_bytes(&p.vs_section).unwrap();
    println!("\"prove_vs\":{{\"section_bytes\":{},\"outer_rounds_per_relation\":[{},{}],\"inner_rounds\":{},\"segment_values\":{}}},",p.vs_section.len(),vs.outer[0].len(),vs.outer[1].len(),vs.inner.len(),vs.v_seg.len());
    twist("twist_regs",&p.regs_section);twist("twist_ram",&p.ram_section);twist("scan",&p.scan_section);
    let tape=mprove::memstages::tape_stage_from_bytes(&p.tape_section).unwrap();
    println!("\"tape\":{{\"section_bytes\":{},\"sumchecks\":{},\"rounds_per_sumcheck\":{:?},\"sumcheck_rounds\":{}}},",p.tape_section.len(),tape.scs.len(),tape.scs.iter().map(|s|s.rounds.len()).collect::<Vec<_>>(),tape.scs.iter().map(|s|s.rounds.len()).sum::<usize>());
    let mut sr=mprove::wire::SectionReader::new(&p.state_section);
    assert_eq!(sr.u32().unwrap(),1);
    let state=mprove::memwire_stages::state_stage_from_bytes(sr.byte_blob().unwrap()).unwrap();
    let continuity=mprove::state_continuity::StateContinuityProof::from_bytes(sr.byte_blob().unwrap(),p.log2_t).unwrap();
    assert!(sr.done());
    println!("\"state\":{{\"section_bytes\":{},\"state_rounds\":{},\"continuity_rounds\":{},\"state_column_values\":{}}},",p.state_section.len(),state.rounds.len(),continuity.rounds.len(),state.bits.len());
    let shift=mprove::memwire_stages::shift_stage_from_bytes(&p.shift_section).unwrap();
    let store=mprove::memwire_stages::store_stage_from_bytes(&p.store_section).unwrap();
    println!("\"shift\":{{\"section_bytes\":{},\"sumcheck_rounds\":{}}},",p.shift_section.len(),shift.sc.sc.rounds.len());
    println!("\"store\":{{\"section_bytes\":{},\"sumcheck_rounds\":{}}},",p.store_section.len(),store.sc.sc.rounds.len());
    let shout=mprove::memstages::shout_stage_from_bytes(&p.shout_section).unwrap();
    println!("\"shout\":{{\"section_bytes\":{},\"sumchecks\":{},\"rounds_per_sumcheck\":{:?},\"sumcheck_rounds\":{}}},",p.shout_section.len(),shout.scs.len(),shout.scs.iter().map(|s|s.rounds.len()).collect::<Vec<_>>(),shout.scs.iter().map(|s|s.rounds.len()).sum::<usize>());
    let extra=mprove::c3::stage_extra_lens(p.log2_t,lq,v.log_rows_rom);
    let (ml,_,l)=mprove::pcs::mosaic_layout_for(v.log_rows_rom,p.log2_t,&extra).unwrap();
    let params=mpcs::params::params_for_log_len((l-7) as u32);
    let rom_log=((1usize<<v.log_rows_rom)*v.cols_rom as usize).next_power_of_two().max(1<<13).trailing_zeros() as usize;
    let pcs_len=mprove::pcs::pcs_wire_len(&p.mosaic_section,l,rom_log+6).unwrap();
    let pcs=mprove::pcs::pcs_proof_from_bytes(&p.mosaic_section[..pcs_len],p.log2_t,v.log_rows_rom,&extra).unwrap();
    println!("\"pcs\":{{\"combined_openings_section_bytes\":{},\"section_bytes\":{},\"mosaic_components\":{},\"G_logical_bits\":{},\"G_packed_bytes\":{},\"batch_rounds\":{},\"ringswitch_rounds\":{},\"ligerito_rounds\":{},\"opened_rows_per_level\":{:?},\"params_dims\":{:?},\"queries\":{},\"log_inv_rate\":{}}},",p.mosaic_section.len(),pcs_len,ml.n_components(),1u64<<l,(1u64<<l)/8,pcs.batch.round_msgs.len(),pcs.rs.rounds.len(),pcs.lig.rounds.len(),pcs.lig.rows.iter().map(|r|r.len()).collect::<Vec<_>>(),params.dims.iter().map(|&(mu,nu)|[mu,nu]).collect::<Vec<_>>(),params.queries,params.log_inv_rate);
    let mut tail=mprove::wire::SectionReader::new(&p.mosaic_section[pcs_len..]);
    let rom_bytes=tail.byte_blob().unwrap();
    let ram_bytes=&tail.buf[tail.pos..];
    let rom=mprove::pcs::bit_table_opening_from_bytes(rom_bytes,(rom_log-7) as u32,rom_log).unwrap();
    let ram=mprove::pcs::bit_table_opening_from_bytes(ram_bytes,v.log_words_ram-1,(v.log_words_ram+6) as usize).unwrap();
    println!("\"rom_open\":{{\"opening_bytes\":{},\"batch_rounds\":{},\"ringswitch_rounds\":{},\"ligerito_rounds\":{}}},",rom_bytes.len(),rom.batch.round_msgs.len(),rom.rs.rounds.len(),rom.lig.rounds.len());
    println!("\"ram0_open\":{{\"opening_bytes\":{},\"batch_rounds\":{},\"ringswitch_rounds\":{},\"ligerito_rounds\":{}}}",ram_bytes.len(),ram.batch.round_msgs.len(),ram.rs.rounds.len(),ram.lig.rounds.len());
    println!("}}}}");
}
