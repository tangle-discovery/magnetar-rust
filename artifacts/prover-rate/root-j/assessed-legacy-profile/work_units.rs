//! Source-bound geometry only: no trace allocation or proving-speed claim.
use mfield::K;

fn main() {
    let (a_rom, log_t, log_l2) = (6u32, 20u32, 3u32);
    let (dual, _, _) = mprove::protocol3::build_dual_relation(a_rom, log_t).unwrap();
    let binary = [&dual.bin.base.a, &dual.bin.base.b, &dual.bin.base.c];
    let field = [&dual.fld.base.a, &dual.fld.base.b, &dual.fld.base.c];
    let bin_nnz: Vec<_> = binary.iter().map(|m| m.nnz()).collect();
    let fld_nnz: Vec<_> = field.iter().map(|m| m.nnz()).collect();
    assert!(binary.iter().flat_map(|m| &m.entries).all(|e| e.2 == K::ZERO || e.2 == K::ONE));
    assert_eq!(dual.bin.base.w_vars, dual.fld.base.w_vars);
    let layout = marith::layout::Layout::new(a_rom, 30, log_t);
    let extras = mprove::c3::stage_extra_lens(log_t, log_l2, a_rom);
    let (mosaic, _, l) = mprove::pcs::mosaic_layout_for(a_rom, log_t, &extras).unwrap();
    let active: u128 = (0..mosaic.n_components()).map(|i| 1u128 << mosaic.log_len(i)).sum();
    let q = 1u128 << log_t;
    let bin_work = bin_nnz.iter().map(|&n| n as u128).sum::<u128>() * q;
    let fld_work = fld_nnz.iter().map(|&n| n as u128).sum::<u128>() * q;
    println!("{{\"scope\":\"deterministic dimensions; not executed operation counts\",\"a_rom\":{a_rom},\"log_t\":{log_t},\"log_l2\":{log_l2},\"q\":{q},\"log_m\":{},\"witness_columns\":{},\"binary_nnz\":{bin_nnz:?},\"field_nnz\":{fld_nnz:?},\"binary_repeated_sparse_entries\":{bin_work},\"field_repeated_sparse_entries\":{fld_work},\"components\":{},\"active_component_bits\":{active},\"mosaic_log_bits\":{l},\"packed_g_bytes\":{},\"witness_packed_bytes\":{},\"step_record_bytes\":{},\"F128_bytes\":{},\"F256_bytes\":{}}}",
        dual.log_m(), layout.total_cols(), mosaic.n_components(), (1u128 << l) / 8,
        q * layout.total_cols() as u128 / 8, std::mem::size_of::<mvm::micro::StepRecord>(),
        std::mem::size_of::<K>(), std::mem::size_of::<mfield::tower256::F256>());
}
