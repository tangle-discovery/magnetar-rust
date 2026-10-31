//! Read-only accounting companion. Compiled against the active workspace rlibs.
use std::{env, fs};
use mprove::{c3, memstages, memwire256 as memwire, memwire_stages256 as memwire_stages, pcs, protocol3, wire};

fn main() -> Result<(), String> {
    let a: Vec<_> = env::args().collect();
    if a.len() != 4 { return Err("usage: decode proof.bin vk.bin public.json".into()); }
    let read = |p: &str| fs::read(p).map_err(|e| e.to_string());
    let bytes = read(&a[1])?;
    let vk = wire::Vk::from_bytes(&read(&a[2])?).map_err(|e| e.to_string())?;
    let public = wire::PublicJson::from_json(&fs::read_to_string(&a[3]).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    if public.program_hex != mprove::audit::hex(&vk.program_sha256) { return Err("program identity".into()); }
    let input = mprove::audit::decode_hex64(&public.input_hex).ok_or("input hex")?;
    let output = mprove::audit::decode_hex(&public.output_hex).ok_or("output hex")?;
    let p = c3::c3_from_bytes(&bytes)?;
    if c3::c3_to_bytes(&p) != bytes { return Err("C3 roundtrip".into()); }
    macro_rules! rt { ($buf:expr, $decode:path, $encode:path) => {
        if $encode(&$decode($buf)?) != *$buf { return Err(stringify!($decode).into()); }
    }; }
    rt!(&p.vs_section, protocol3::vs_proof_from_bytes, protocol3::vs_proof_to_bytes);
    for b in [&p.regs_section, &p.ram_section, &p.scan_section] {
        rt!(b, memwire::twist_stage_from_bytes, memwire::twist_stage_to_bytes);
    }
    rt!(&p.tape_section, memstages::tape_stage_from_bytes, memstages::tape_stage_to_bytes);
    rt!(&p.shift_section, memwire_stages::shift_stage_from_bytes, memwire_stages::shift_stage_to_bytes);
    rt!(&p.store_section, memwire_stages::store_stage_from_bytes, memwire_stages::store_stage_to_bytes);
    rt!(&p.shout_section, memstages::shout_stage_from_bytes, memstages::shout_stage_to_bytes);
    let mut state = wire::SectionReader::new(&p.state_section);
    if state.u32().map_err(|e|e.to_string())? != 1 { return Err("state version".into()); }
    let final_xor = state.byte_blob().map_err(|e|e.to_string())?;
    rt!(&final_xor.to_vec(), memwire_stages::state_stage_from_bytes, memwire_stages::state_stage_to_bytes);
    let continuity_bytes = state.byte_blob().map_err(|e|e.to_string())?;
    let continuity = mprove::state_continuity::StateContinuityProof::from_bytes(continuity_bytes, p.log2_t)?;
    if continuity.to_bytes() != continuity_bytes || !state.done() { return Err("state roundtrip".into()); }
    let log_l2 = output.len().max(1).next_power_of_two().trailing_zeros();
    let extras = c3::stage_extra_lens(p.log2_t, log_l2, vk.log_rows_rom);
    let (_, _, l) = pcs::mosaic_layout_for(vk.log_rows_rom, p.log2_t, &extras)?;
    let rom_log = (vk.log_rows_rom + vk.cols_rom.next_power_of_two().trailing_zeros()).max(13);
    let n = pcs::pcs_wire_len(&p.mosaic_section, l, rom_log as usize)?;
    let g = pcs::pcs_proof_from_bytes(&p.mosaic_section[..n], p.log2_t, vk.log_rows_rom, &extras)?;
    if pcs::pcs_proof_to_bytes(&g, p.log2_t, vk.log_rows_rom, &extras) != p.mosaic_section[..n] {
        return Err("G roundtrip".into());
    }
    let mut tail = wire::SectionReader::new(&p.mosaic_section[n..]);
    let rom_bytes = tail.byte_blob().map_err(|e|e.to_string())?;
    let ram_bytes = &p.mosaic_section[n+4+rom_bytes.len()..];
    let rom = pcs::bit_table_opening_from_bytes(rom_bytes, rom_log-7, rom_log as usize)?;
    let ram_log = vk.log_words_ram + 6;
    let ram = pcs::bit_table_opening_from_bytes(ram_bytes, ram_log-7, ram_log as usize)?;
    if pcs::bit_table_opening_to_bytes(&rom, rom_log-7) != rom_bytes ||
       pcs::bit_table_opening_to_bytes(&ram, ram_log-7) != ram_bytes { return Err("preprocess opening roundtrip".into()); }
    c3::verify_c3_for_cycles(&vk, &input, &output, &bytes, p.requested_cycles as u64)?;
    println!("ACCEPT_ROUNDTRIP log_t={} retired={} requested_cycles={} g_log={} rom_log={} ram_log={}", p.log2_t, p.retired, p.requested_cycles, l, rom_log, ram_log);
    for (name, log, lig) in [("G", l as u32-7, &g.lig), ("ROM", rom_log-7, &rom.lig), ("RAM0", ram_log-7, &ram.lig)] {
        let params = mpcs::params::params_for_log_len(log);
        let dims = params.dims.iter().map(|(mu,nu)| format!("[{},{}]",mu,nu)).collect::<Vec<_>>().join(",");
        let row_fields: usize = lig.rows.iter().flat_map(|x|x.iter()).map(|x|x.len()).sum();
        let path_nodes: usize = lig.paths.iter().flat_map(|x|x.iter()).map(|x|x.len()).sum();
        println!("{} {{\"dims\":[{}],\"queries\":{},\"log_inv_rate\":{},\"native_roots\":{},\"native_row_fields\":{},\"native_path_nodes\":{},\"native_rounds\":{}}}", name,dims,params.queries,params.log_inv_rate,lig.roots.len(),row_fields,path_nodes,lig.rounds.len());
    }
    Ok(())
}
