//! Native C3 byte conservation, including every joint-PCS oracle and terminal.
//! Usage: proof_anatomy_e VK PROOF PUBLIC [requested-cycles]
//! A successful report is accounting and native verification, not a security proof.

use mpcs::commit::LigeritoParams;
use mprove::{c3, pcs, wire::{PublicJson, Vk}};
use std::{env, fs};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 { return Err("odd hex length".into()); }
    s.as_bytes().chunks_exact(2).map(|b| {
        let s = std::str::from_utf8(b).map_err(|e| e.to_string())?;
        u8::from_str_radix(s, 16).map_err(|e| e.to_string())
    }).collect()
}

struct Walk<'a> { raw: &'a [u8], pos: usize, end: usize, rows: Vec<String> }
impl Walk<'_> {
    fn take(&mut self, name: &str, n: usize) -> Result<(), String> {
        let end = self.pos.checked_add(n).ok_or("byte overflow")?;
        if end > self.end { return Err(format!("{name}: extends beyond section")); }
        self.rows.push(format!("{{\"name\":\"{name}\",\"offset\":{},\"bytes\":{n},\"sha256\":\"{}\"}}",
            self.pos, hex(&mhash::sha256(&self.raw[self.pos..end]))));
        self.pos = end;
        Ok(())
    }
}

fn codeword(name: &str, p: &LigeritoParams, level: usize) -> String {
    let (mu, nu) = p.dims[level];
    let rows = 1u64 << (mu + p.log_inv_rate);
    let cols = 1u64 << (nu + u32::from(level != 0));
    let queries = (p.queries as u64).min(rows);
    format!("{{\"name\":\"{name}\",\"level\":{level},\"mu\":{mu},\"nu\":{nu},\"encoded_rows\":{rows},\"columns_f128\":{cols},\"encoded_codeword_bytes\":{},\"transmitted_rows\":{queries},\"transmitted_row_bytes\":{},\"transmitted_path_bytes\":{},\"partial\":{}}}",
        rows * cols * 16, queries * cols * 16, queries * (mu + p.log_inv_rate) as u64 * 32, queries < rows)
}

fn run() -> Result<(), String> {
    let args: Vec<_> = env::args().skip(1).collect();
    if !(3..=4).contains(&args.len()) { return Err("usage: proof_anatomy_e VK PROOF PUBLIC [requested-cycles]".into()); }
    let vk_raw = fs::read(&args[0]).map_err(|e| e.to_string())?;
    let raw = fs::read(&args[1]).map_err(|e| e.to_string())?;
    let public_raw = fs::read(&args[2]).map_err(|e| e.to_string())?;
    let vk = Vk::from_bytes(&vk_raw).map_err(|e| e.to_string())?;
    let public = PublicJson::from_json(std::str::from_utf8(&public_raw).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let input: [u8; 32] = unhex(&public.input_hex)?.try_into().map_err(|_| "input must be32bytes")?;
    let output = unhex(&public.output_hex)?;
    let p = c3::c3_from_bytes(&raw)?;
    if c3::c3_to_bytes(&p) != raw { return Err("C3 roundtrip changed bytes".into()); }
    let requested = if args.len() == 4 { args[3].parse::<u64>().map_err(|e| e.to_string())? } else { p.requested_cycles as u64 };
    c3::verify_c3_for_cycles(&vk, &input, &output, &raw, requested)?;
    if hex(&vk.program_sha256) != public.program_hex { return Err("public program differs from key".into()); }
    let log_output = output.len().max(1).next_power_of_two().trailing_zeros();
    let extra = c3::stage_extra_lens(p.log2_t, log_output, vk.log_rows_rom);
    let (_, _, g_bits) = pcs::mosaic_layout_for(vk.log_rows_rom, p.log2_t, &extra)?;
    let rom_bits = (vk.log_rows_rom + vk.cols_rom.next_power_of_two().trailing_zeros()).max(13);
    let rom_n = rom_bits - 7;
    // MEM4 preprocessing commits 128-bit sparse records; the key's log is
    // the slot count and is already the packed-F128 dimension.
    let ram_n = vk.log_words_ram;
    let total = pcs::total::from_bytes(&p.mosaic_section, vk.log_rows_rom, p.log2_t, &extra, rom_n, ram_n)?;
    let reencoded = pcs::total::to_bytes(&total, vk.log_rows_rom, p.log2_t, &extra, rom_n, ram_n)?;
    if reencoded != p.mosaic_section { return Err("joint PCS roundtrip changed bytes".into()); }
    let sections = [
        ("requested_cycles", 4), ("VS", p.vs_section.len()),
        ("registers", p.regs_section.len()), ("RAM", p.ram_section.len()),
        ("tape", p.tape_section.len()), ("scan", p.scan_section.len()),
        ("state", p.state_section.len()), ("shift", p.shift_section.len()),
        ("store", p.store_section.len()), ("Shout", p.shout_section.len()),
        ("Mosaic", p.mosaic_section.len()),
    ];
    let mut outer = Walk { raw: &raw, pos: 16, end: raw.len(), rows: vec![] };
    let mut payload_sum = 0;
    let mut mosaic_offset = 0;
    for (name, n) in sections {
        let length = raw.get(outer.pos..outer.pos + 4).ok_or("missing section length")?;
        if u32::from_le_bytes(length.try_into().unwrap()) as usize != n { return Err("section length mismatch".into()); }
        outer.pos += 4;
        if name == "Mosaic" { mosaic_offset = outer.pos; }
        outer.take(name, n)?;
        payload_sum += n;
    }
    if outer.pos != raw.len() || payload_sum + 60 != raw.len() { return Err("outer byte conservation failed".into()); }
    let mut w = Walk { raw: &raw, pos: mosaic_offset, end: raw.len(), rows: vec![] };
    w.take("cm_G", 32)?;
    w.take("C3_PCS_version", 8)?;
    let reductions = [
        ("G", &total.witness.batch, &total.witness.rs),
        ("ROM", &total.rom.batch, &total.rom.rs),
        ("RAM0", &total.ram0.batch, &total.ram0.rs),
    ];
    for (name, batch, rs) in reductions {
        w.take(&format!("{name}.batch_point"), batch.r_G.len() * 32)?;
        w.take(&format!("{name}.batch_value"), 32)?;
        w.take(&format!("{name}.batch_rounds"), batch.round_msgs.len() * 96)?;
        w.take(&format!("{name}.ring_switch"), rs.to_bytes().len())?;
    }
    w.take("joint_version", 8)?;
    w.take("joint_folded_root", 32)?;
    let labels = ["G", "ROM", "RAM0"];
    let mut codewords = Vec::new();
    let params = [mpcs::params::params_for_log_len((g_bits - 7) as u32),
        mpcs::params::params_for_log_len_lagrange(rom_n), mpcs::params::params_for_log_len_lagrange(ram_n)];
    for (i, top) in total.evaluation.top.iter().enumerate() {
        for (j, (row, path)) in top.rows.iter().zip(&top.paths).enumerate() {
            w.take(&format!("{}.top.row{j}", labels[i]), row.len() * 16)?;
            w.take(&format!("{}.top.path{j}", labels[i]), path.len() * 32)?;
        }
        codewords.push(codeword(labels[i], &params[i], 0));
    }
    w.take("joint_sumcheck", total.evaluation.rounds.len() * 96)?;
    w.take("joint_terminal_value", 32)?;
    let terminal = &total.evaluation.terminal;
    let tp = pcs::total::terminal_parameters(vk.log_rows_rom, p.log2_t, &extra, rom_n, ram_n)?;
    w.take("terminal.recursive_roots", terminal.roots.len() * 32)?;
    for (i, rows) in terminal.rows.iter().enumerate() {
        w.take(&format!("terminal.level{i}.rows"), rows.iter().map(|r| r.len() * 16).sum())?;
        codewords.push(codeword("terminal", &tp, i));
    }
    for (i, paths) in terminal.paths.iter().enumerate() {
        w.take(&format!("terminal.level{i}.paths"), paths.iter().map(|r| r.len() * 32).sum())?;
    }
    w.take("terminal.sumcheck", terminal.rounds.len() * 96)?;
    w.take("terminal.disclosed_bottom_oracle", terminal.terminal.len() * 32)?;
    w.take("terminal.w", 32)?;
    if w.pos != w.end { return Err(format!("unaccounted Mosaic bytes: {}", w.end - w.pos)); }
    let levels = pcs::total::check_query_budget(vk.log_rows_rom, p.log2_t, &extra, rom_n, ram_n)?;
    let bits = mpcs::params::provable_bits(mpcs::params::QUERIES, mpcs::params::LOG_INV_RATE);
    println!("{{\"status\":\"NATIVE_BYTE_CONSERVATION_PASS\",\"proof_bytes\":{},\"proof_sha256\":\"{}\",\"key_bytes\":{},\"key_sha256\":\"{}\",\"public_bytes\":{},\"public_sha256\":\"{}\",\"input_bytes\":32,\"output_bytes\":{},\"trace_rows\":{},\"retired_rv64i\":{},\"requested_cycles\":{},\"framing_bytes\":60,\"g_log_bits\":{},\"source_packed_logs\":[{},{},{}],\"terminal_schedule\":{:?},\"partial_levels\":{},\"conditional_query_bits_per_level\":{},\"conditional_query_union_bits\":{},\"established_system_bits\":0,\"sections\":[{}],\"mosaic_spans\":[{}],\"codewords\":[{}],\"scope\":\"native verification and byte accounting; codeword allocation sizes are separate from transmitted bytes; extraction, reductions and Fiat-Shamir premises remain open\"}}",
        raw.len(), hex(&mhash::sha256(&raw)), vk_raw.len(), hex(&mhash::sha256(&vk_raw)), public_raw.len(), hex(&mhash::sha256(&public_raw)), output.len(),
        1u64 << p.log2_t, p.retired, requested, g_bits, g_bits - 7, rom_n, ram_n,
        tp.dims.iter().map(|&(a,b)| [a,b]).collect::<Vec<_>>(), levels, bits, bits - (levels as f64).log2(),
        outer.rows.join(","), w.rows.join(","), codewords.join(","));
    Ok(())
}

fn main() {
    if let Err(e) = run() { eprintln!("proof anatomy: {e}"); std::process::exit(1); }
}
