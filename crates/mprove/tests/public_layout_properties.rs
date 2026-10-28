//! Independent public-output evaluation and shape invariants for this audit.
use mfield::K;

#[test]
fn output_mle_matches_direct_byte_weight_sum_at_padding_edges() {
    for len in [0usize, 1, 7, 8, 4095, 4096, 4097] {
        let padded = len.max(1).next_power_of_two();
        let lq = padded.trailing_zeros();
        let pt: Vec<K> = (0..lq + 3).map(|i| K(0x123456789 + i as u128 * 17)).collect();
        let out: Vec<u8> = (0..len).map(|q| (q.wrapping_mul(71) ^ (q >> 4)) as u8).collect();
        // Direct Lagrange expansion grouped by bytes; production uses a
        // bit-transposed table followed by destructive tensor folding.
        let mut want = K::ZERO;
        for (q, &byte) in out.iter().enumerate() {
            let wq = mpoly::eq_eval(&pt[..lq as usize], q as u64);
            let mut wb = K::ZERO;
            for b in 0..8 {
                if byte & (1 << b) != 0 {
                    wb = wb + mpoly::eq_eval(&pt[lq as usize..], b);
                }
            }
            want = want + wq * wb;
        }
        assert_eq!(mprove::memstages::q8_public_mle(&out, lq, &pt), want, "output len {len}");
    }
}

#[test]
fn public_layout_uses_trace_exponents_without_expanding_trace_rows() {
    for a_rom in [1u32, 6, 15, 30] {
        let base = marith::layout::Layout::new(a_rom, 30, 12);
        for log_t in 12..=20 {
            let layout = marith::layout::Layout::new(a_rom, 30, log_t);
            assert_eq!(layout.total_cols(), base.total_cols());
            assert_eq!(layout.subcubes(), base.subcubes());
            let extra = mprove::c3::stage_extra_lens(log_t, 3, a_rom);
            let (ml, codes, l) = mprove::pcs::mosaic_layout_for(a_rom, log_t, &extra).unwrap();
            let base_extra = mprove::c3::stage_extra_lens(12, 3, a_rom);
            let (base_ml, base_codes, base_l) = mprove::pcs::mosaic_layout_for(a_rom, 12, &base_extra).unwrap();
            assert_eq!(ml.n_components(), base_ml.n_components());
            assert_eq!(codes, base_codes);
            assert_eq!(l - log_t as usize, base_l - 12);
        }
    }
}
