//! Derive verifier work dimensions from actual vk/public/proof files.
//! Usage: verify_growth_counts VK PUBLIC PROOF. This reports dimensions,
//! not proof validity or a performance verdict; run magnetar-verify too.
use mprove::{audit, c3, pcs, wire};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(args.len(), 4, "usage: verify_growth_counts VK PUBLIC PROOF");
    let vk = wire::Vk::from_bytes(&std::fs::read(&args[1]).unwrap()).unwrap();
    vk.check_c3().unwrap();
    let public = wire::PublicJson::from_json(&std::fs::read_to_string(&args[2]).unwrap()).unwrap();
    let output = audit::decode_hex(&public.output_hex).unwrap();
    let proof_bytes = std::fs::read(&args[3]).unwrap();
    let proof = c3::c3_from_bytes(&proof_bytes).unwrap();
    let log_t = proof.log2_t;
    assert!(log_t <= 24 && proof.retired as u64 <= (1u64 << log_t));
    let log_l2 = output.len().max(1).next_power_of_two().trailing_zeros();
    let extra = c3::stage_extra_lens(log_t, log_l2, vk.log_rows_rom);
    let (ml, _, l) = pcs::mosaic_layout_for(vk.log_rows_rom, log_t, &extra).unwrap();
    let layout = marith::layout::Layout::new(vk.log_rows_rom, 30, log_t);
    let components = ml.n_components() as u64;
    let (dual, seg, _) = mprove::protocol3::build_dual_relation(vk.log_rows_rom, log_t).unwrap();
    println!("{{\"stage\":\"virtual_spartan\",\"outer_rounds_each\":{},\"inner_rounds\":{},\"fixed_eq_table_entries\":{},\"public_x_entries\":{}}}", log_t as usize + dual.log_m(), dual.log_m(), 3usize << dual.log_m(), dual.bin.base.x_vars);
    for (name, section) in [
        ("regs", &proof.regs_section),
        ("ram", &proof.ram_section),
        ("scan", &proof.scan_section),
    ] {
        let p = mprove::memwire::twist_stage_from_bytes(section).unwrap();
        let checks =
            p.i2.iter()
                .chain(std::iter::once(&p.i3))
                .chain(p.i1.iter())
                .chain(p.onehot.iter().flatten().map(|o| &o.sc))
                .chain(p.nonempty.iter().flatten())
                .chain(p.bitbind.iter().map(|b| &b.sc));
        let (mut rounds, mut degree_units, mut instances) = (0usize, 0usize, 0usize);
        for c in checks {
            instances += 1;
            rounds += c.sc.rounds.len();
            degree_units +=
                c.sc.rounds
                    .iter()
                    .map(|r| r.0.len().saturating_sub(1))
                    .sum::<usize>();
        }
        // Emitted degree slots, not a complete security derivation: random
        // identity/one-hot checks add further errors outside these rounds.
        println!("{{\"stage\":\"twist_{name}\",\"sumcheck_instances\":{instances},\"sumcheck_rounds\":{rounds},\"emitted_degree_units\":{degree_units},\"challenge_bits\":128}}");
    }
    let shift = mprove::memwire_stages::shift_stage_from_bytes(&proof.shift_section).unwrap();
    let store = mprove::memwire_stages::store_stage_from_bytes(&proof.store_section).unwrap();
    println!(
        "{{\"stage\":\"routers\",\"shift_rounds\":{},\"store_rounds\":{},\"challenge_bits\":128}}",
        shift.sc.sc.rounds.len(),
        store.sc.sc.rounds.len()
    );
    let rom_width = mvm::rom::RomRow::width_bits(vk.log_rows_rom) as usize;
    let rom_log = ((1usize << vk.log_rows_rom) * rom_width.next_power_of_two())
        .max(1 << 13)
        .trailing_zeros();
    println!("{{\"log2_t\":{log_t},\"cycles\":{},\"retired\":{},\"proof_bytes\":{},\"output_bytes\":{},\"log_rows_rom\":{},\"log_words_ram\":{},\"segments\":{},\"aux_registry\":{},\"vs_subcubes\":{},\"mosaic_components\":{components},\"mosaic_bit_log_len\":{l},\"mosaic_pair_disjoint_checks_per_layout\":{}}}", 1u64 << log_t, proof.retired, proof_bytes.len(), output.len(), vk.log_rows_rom, vk.log_words_ram, layout.segs.len(), layout.aux.len(), seg.segments.len(), components * (components - 1) / 2);
    let mut partial = 0;
    for (name, n, tensor) in [
        ("G", (l - 7) as u32, true),
        ("ROM", rom_log - 7, false),
        ("RAM0", vk.log_words_ram - 1, false),
    ] {
        let p = if tensor {
            mpcs::params::params_for_log_len(n)
        } else {
            mpcs::params::params_for_log_len_lagrange(n)
        };
        partial += mpcs::params::partial_levels(&p);
        let mut factors = 0u64;
        let mut queries = 0u64;
        let mut row_elements = 0u64;
        let mut path_nodes = 0u64;
        for (i, &(mu, nu)) in p.dims.iter().enumerate() {
            let s = (p.queries as u64).min(1u64 << (mu + p.log_inv_rate));
            let cols = 1u64 << (nu + u32::from(i > 0));
            queries += s;
            factors += s * mu as u64;
            row_elements += s * cols;
            path_nodes += s * (mu + p.log_inv_rate) as u64;
            println!("{{\"opening\":\"{name}\",\"level\":{i},\"mu\":{mu},\"nu\":{nu},\"queries\":{s},\"row_elements\":{},\"path_nodes\":{},\"basis\":\"{}\"}}", s * cols, s * (mu + p.log_inv_rate) as u64, if tensor { "tensor" } else { "lagrange" });
        }
        // Exact source-level calls in lag_level_sum_tensor: two F256 muls
        // per factor, then two per query; one K square + mul per factor.
        println!("{{\"opening\":\"{name}\",\"packed_log_len\":{n},\"sumcheck_rounds\":{},\"queries_total\":{queries},\"decoded_K_elements\":{row_elements},\"merkle_path_nodes\":{path_nodes},\"tensor_factor_iterations\":{},\"tensor_F256_mul_calls\":{},\"tensor_K_square_calls\":{},\"tensor_K_mul_calls\":{}}}", p.dims[0].0, if tensor { factors } else { 0 }, if tensor { 2 * factors + 2 * queries } else { 0 }, if tensor { factors } else { 0 }, if tensor { factors } else { 0 });
    }
    let bits = mpcs::params::provable_bits(mpcs::params::QUERIES, mpcs::params::LOG_INV_RATE)
        - (partial as f64).log2();
    assert!(bits >= 120.0);
    println!("{{\"partial_levels\":{partial},\"query_union_bits\":{bits:.12},\"validity\":\"DIMENSIONS_ONLY\"}}");
}
