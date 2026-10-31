//! Read-only native framing/codec calibration and statement geometry.
//! Usage: magnetar-proof-anatomy PROOF VK PUBLIC [PROGRAM SEED]
//! Optional execution binds retired/micro/padded counts; it is not verification.
use mprove::{c3, memstages, memwire, memwire_stages, protocol3, wire};

fn main() {
    if let Err(e) = run() {
        eprintln!("magnetar-proof-anatomy: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 && args.len() != 6 {
        return Err("usage: magnetar-proof-anatomy PROOF VK PUBLIC [PROGRAM SEED]".into());
    }
    let read = |p: &str| std::fs::read(p).map_err(|e| format!("read {p}: {e}"));
    let bytes = read(&args[1])?;
    let a = wire::inspect_c3_framing(&bytes).map_err(|e| e.to_string())?;
    if a.log2_t > 24 || (a.retired as u64) > (1u64 << a.log2_t) {
        return Err("trace header outside C3 range".into());
    }
    let vk_bytes = read(&args[2])?;
    let vk = wire::Vk::from_bytes(&vk_bytes).map_err(|e| e.to_string())?;
    vk.check_c3()?;
    let public_bytes = read(&args[3])?;
    let public = wire::PublicJson::from_json(
        std::str::from_utf8(&public_bytes).map_err(|e| e.to_string())?,
    ).map_err(|e| e.to_string())?;
    if public.output_hex.len() % 2 != 0 || !public.output_hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("invalid output hex".into());
    }
    let p = c3::c3_from_bytes(&bytes)?;
    if c3::c3_to_bytes(&p) != bytes { return Err("C3 roundtrip mismatch".into()); }
    macro_rules! roundtrip {
        ($field:expr, $decode:path, $encode:path) => {
            if $encode(&$decode($field)?) != *$field { return Err("codec roundtrip mismatch".into()); }
        };
    }
    roundtrip!(&p.vs_section, protocol3::vs_proof_from_bytes, protocol3::vs_proof_to_bytes);
    for section in [&p.regs_section, &p.ram_section, &p.scan_section] {
        roundtrip!(section, memwire::twist_stage_from_bytes, memwire::twist_stage_to_bytes);
    }
    roundtrip!(&p.tape_section, memstages::tape_stage_from_bytes, memstages::tape_stage_to_bytes);
    roundtrip!(&p.state_section, memwire_stages::state_stage_from_bytes, memwire_stages::state_stage_to_bytes);
    roundtrip!(&p.shift_section, memwire_stages::shift_stage_from_bytes, memwire_stages::shift_stage_to_bytes);
    roundtrip!(&p.store_section, memwire_stages::store_stage_from_bytes, memwire_stages::store_stage_to_bytes);
    roundtrip!(&p.shout_section, memstages::shout_stage_from_bytes, memstages::shout_stage_to_bytes);
    let log_l2 = (public.output_hex.len() / 2).max(1).next_power_of_two().trailing_zeros();
    let extra = c3::stage_extra_lens(a.log2_t, log_l2, vk.log_rows_rom);
    let (_, _, l) = mprove::pcs::mosaic_layout_for(vk.log_rows_rom, a.log2_t, &extra)?;
    let pcs_len = mprove::pcs::pcs_wire_len(&p.mosaic_section, l, 0)?;
    let pcs = mprove::pcs::pcs_proof_from_bytes(&p.mosaic_section[..pcs_len], a.log2_t, vk.log_rows_rom, &extra)?;
    if mprove::pcs::pcs_proof_to_bytes(&pcs, a.log2_t, vk.log_rows_rom, &extra) != p.mosaic_section[..pcs_len] {
        return Err("Mosaic roundtrip mismatch".into());
    }
    let rom_log = ((1usize << vk.log_rows_rom) * (vk.cols_rom as usize).next_power_of_two()).max(1 << 13).trailing_zeros();
    let mut tail = wire::SectionReader::new(&p.mosaic_section[pcs_len..]);
    let rom_len = tail.u32().map_err(|e| e.to_string())? as usize;
    let rom_bytes = tail.take(rom_len).map_err(|e| e.to_string())?;
    let ram0_bytes = tail.take(tail.buf.len() - tail.pos).map_err(|e| e.to_string())?;
    for (part, vars) in [(rom_bytes, rom_log), (ram0_bytes, vk.log_words_ram + 6)] {
        let decoded = mprove::pcs::bit_table_opening_from_bytes(part, vars - 7, vars as usize)?;
        if mprove::pcs::bit_table_opening_to_bytes(&decoded, vars - 7) != part {
            return Err("preprocess opening roundtrip mismatch".into());
        }
    }
    let mut trace = "null".to_string();
    if args.len() == 6 {
        let elf_bytes = read(&args[4])?;
        let prog = mvm::elf::load(&elf_bytes).map_err(|e| e.to_string())?;
        let exp = mvm::virt::expand(&prog).map_err(|e| format!("{e:?}"))?;
        let input: [u8; 32] = read(&args[5])?.try_into().map_err(|_| "seed must be 32 bytes")?;
        if mprove::audit::hex(&mhash::sha256(&elf_bytes)) != public.program_hex || mprove::audit::hex(&input) != public.input_hex {
            return Err("ELF/seed does not match public instance".into());
        }
        let (records, output) = protocol3::run_guest_with_end(&prog, &exp, input, 1u64 << a.log2_t)?;
        let first_halt = records.iter().position(|r| r.halted).ok_or("no halted row")?;
        let retired = records.last().ok_or("empty trace")?.retired;
        if records.len() != 1usize << a.log2_t || retired != a.retired || mprove::audit::hex(&output) != public.output_hex {
            return Err("executed trace/output does not match proof header/public instance".into());
        }
        trace = format!("{{\"retired\":{retired},\"micro_active_rows\":{first_halt},\"first_halted_row\":{first_halt},\"padded_rows\":{},\"elf_sha256\":\"{}\",\"seed_hex\":\"{}\"}}", records.len(), mprove::audit::hex(&mhash::sha256(&elf_bytes)), mprove::audit::hex(&input));
    }
    let sections: Vec<String> = a.sections.iter().map(|s| format!("{{\"name\":\"{}\",\"prefix_offset\":{},\"payload_offset\":{},\"payload_bytes\":{}}}",s.name,s.prefix_offset,s.payload_offset,s.payload_bytes)).collect();
    println!("{{\"scope\":\"structural accounting and codec roundtrip; cryptographic validity separate\",\"file_bytes\":{},\"proof_sha256\":\"{}\",\"vk_bytes\":{},\"log2_t\":{},\"retired\":{},\"mosaic_vars\":{l},\"rom_vars\":{rom_log},\"ram0_vars\":{},\"sections\":[{}],\"trace\":{trace}}}", bytes.len(),mprove::audit::hex(&mhash::sha256(&bytes)),vk_bytes.len(),a.log2_t,a.retired,vk.log_words_ram+6,sections.join(","));
    Ok(())
}
