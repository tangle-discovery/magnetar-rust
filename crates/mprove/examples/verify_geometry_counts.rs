//! Source-geometry scenarios, independently of proof availability/validity.
//! Usage: verify_geometry_counts VK OUTPUT_BYTES; prints n=12 and n=20.
use mprove::{c3, pcs, wire};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(
        args.len(),
        3,
        "usage: verify_geometry_counts VK OUTPUT_BYTES"
    );
    let vk = wire::Vk::from_bytes(&std::fs::read(&args[1]).unwrap()).unwrap();
    vk.check_c3().unwrap();
    let output_bytes = args[2].parse::<usize>().unwrap();
    let log_l2 = output_bytes.max(1).next_power_of_two().trailing_zeros();
    for log_t in [12u32, 20] {
        let extra = c3::stage_extra_lens(log_t, log_l2, vk.log_rows_rom);
        let (ml, _, l) = pcs::mosaic_layout_for(vk.log_rows_rom, log_t, &extra).unwrap();
        let p = mpcs::params::params_for_log_len((l - 7) as u32);
        let mut factors = 0u64;
        let mut rows = 0u64;
        let mut elements = 0u64;
        let mut nodes = 0u64;
        for (i, &(mu, nu)) in p.dims.iter().enumerate() {
            let s = (p.queries as u64).min(1u64 << (mu + p.log_inv_rate));
            factors += s * mu as u64;
            rows += s;
            elements += s * (1u64 << (nu + u32::from(i > 0)));
            nodes += s * (mu + p.log_inv_rate) as u64;
            println!("{{\"validity\":\"SOURCE_GEOMETRY_SCENARIO\",\"log2_t\":{log_t},\"mu\":{mu},\"nu\":{nu},\"queries\":{s}}}");
        }
        let (dual, _, _) = mprove::protocol3::build_dual_relation(vk.log_rows_rom, log_t).unwrap();
        println!("{{\"validity\":\"SOURCE_GEOMETRY_SCENARIO\",\"log2_t\":{log_t},\"output_bytes\":{output_bytes},\"log_rows_rom\":{},\"log_words_ram\":{},\"mosaic_components\":{},\"mosaic_bit_log_len\":{l},\"packed_log_len\":{},\"tensor_factor_iterations\":{factors},\"tensor_F256_mul_calls\":{},\"tensor_K_square_calls\":{factors},\"tensor_K_mul_calls\":{factors},\"rows\":{rows},\"decoded_K_elements\":{elements},\"merkle_path_nodes\":{nodes},\"vs_outer_rounds_each\":{},\"vs_inner_rounds\":{},\"fixed_vs_eq_table_entries\":{},\"shift_rounds\":{},\"store_rounds\":{}}}", vk.log_rows_rom, vk.log_words_ram, ml.n_components(), l - 7, 2 * factors + 2 * rows, log_t as usize + dual.log_m(), dual.log_m(), 3usize << dual.log_m(), log_t + 21, log_t + 12);
    }
}
