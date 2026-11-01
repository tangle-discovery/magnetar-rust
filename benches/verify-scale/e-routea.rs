//! Read-only RouteA geometry/retirement inspector; uses the production crates.
//! Build through e-routea.py. No cryptographic implementation lives here.
use std::{env, fs};
use mpcs::{commit::LigeritoParams, params, rs::PcsBasis};

fn schedule(label: &str, p: &LigeritoParams, top_only: bool) {
    for (i, &(mu, nu)) in p.dims.iter().take(if top_only { 1 } else { p.dims.len() }).enumerate() {
        let s = p.queries.min(1usize << (mu + p.log_inv_rate));
        let width = 1usize << (nu + usize::from(i != 0) as u32);
        println!("level\t{label}\t{i}\tmu={mu}\tnu={nu}\tqueries={s}\twidth={width}\trow_bytes={}\tpath_hashes={}\tdot_products={}\ttensor_factors={}",
            s*width*16, s*(mu+p.log_inv_rate) as usize,
            s*(1usize << nu),
            if p.basis == PcsBasis::Tensor { s*mu as usize } else { 0 });
    }
    if top_only { return; }
    let bottom = 1usize << p.dims.last().unwrap().0;
    println!("terminal\t{label}\tentries={bottom}\tbytes={}\tfold_products={}\tmodeled_proof_bytes={}",
        bottom*32, bottom-1, params::modeled_bytes_per_opening(p));
}

fn main() {
    let args: Vec<_> = env::args().collect();
    let vk = mprove::wire::Vk::from_bytes(&fs::read(&args[1]).unwrap()).unwrap();
    vk.check_c3().unwrap();
    let log_t: u32 = args[2].parse().unwrap();
    let output_bytes: usize = args[3].parse().unwrap();
    let lq = output_bytes.max(1).next_power_of_two().trailing_zeros();
    let extra = mprove::c3::stage_extra_lens(log_t, lq, vk.log_rows_rom);
    let (layout, _, l) = mprove::pcs::mosaic_layout_for(vk.log_rows_rom, log_t, &extra).unwrap();
    let rom_n = (vk.log_rows_rom + vk.cols_rom.next_power_of_two().trailing_zeros()).max(13)-7;
    let ram_n = vk.log_words_ram-1;
    println!("geometry\tlog_t={log_t}\tlog_g={l}\tcomponents={}\trom_n={rom_n}\tram_n={ram_n}\tvk_bytes={}",
        layout.n_components(), vk.to_bytes().len());
    schedule("witness", &params::params_for_log_len((l-7) as u32), true);
    schedule("rom", &params::params_for_log_len_lagrange(rom_n), true);
    schedule("ram0", &params::params_for_log_len_lagrange(ram_n), true);
    schedule("joint", &mprove::pcs::total::terminal_parameters(vk.log_rows_rom, log_t, &extra, rom_n, ram_n).unwrap(), false);
    let cpu_layout = marith::layout::Layout::new(vk.log_rows_rom, 30, log_t);
    let cols = marith::cols::Cols::new(cpu_layout.clone());
    let zc = marith::r1cs::ZCols::new(vk.log_rows_rom, cpu_layout.total_cols());
    let base = marith::s1::build_s1(&cols, &marith::visa::MachineConfig::FULL, &zc);
    println!("s1\trows={}\tnnz={}", base.mats.rows.len(), base.mats.rows.iter().map(|r| r.a.len()+r.b.len()+r.c.len()).sum::<usize>());
    if let Some(path) = args.get(4) {
        let p = mprove::c3::c3_from_bytes(&fs::read(path).unwrap()).unwrap();
        println!("proof\tretired={}\trequested={}\tlog_t={}\toutput_bytes={}",
            p.retired, p.requested_cycles, p.log2_t, p.output.len());
        let (registers, a1) = mprove::ecall_a1::split_register_section(&p.regs_section, &cpu_layout).unwrap();
        println!("a1\tlog_t={}\tsource_blocks={}\tpcs_claims={}\trounds={}\tdegree=4\twire_bytes={}\tregister_bytes={}\tregister_section_bytes={}",
            a1.log_t, a1.source_values.len(), a1.source_values.len()+3, a1.rounds.len(), a1.to_bytes().len(), registers.len(), p.regs_section.len());
    }
}
