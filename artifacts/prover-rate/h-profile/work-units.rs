// Public geometry only: no proving, witness construction, transcript changes,
// or changes to the measured release. Link against the exact release rlibs.
fn main() {
    let (a_rom, log_t, log_l2) = (6, 20, 3); // from e20 stderr + rvrun's 8-byte output
    let t = 1u64 << log_t;
    let layout = marith::layout::Layout::new(a_rom, 30, log_t);
    let (dual, _, w_vars) = mprove::protocol3::build_dual_relation(a_rom, log_t).unwrap();
    let extra = mprove::c3::stage_extra_lens(log_t, log_l2, a_rom);
    let (mosaic, _, l) = mprove::pcs::mosaic_layout_for(a_rom, log_t, &extra).unwrap();
    let params = mpcs::params::params_for_log_len((l-7) as u32);
    println!("{{\"a_rom\":{a_rom},\"log_t\":{log_t},\"log_l2\":{log_l2},\"T\":{t},\"w_vars\":{w_vars},\"packed_witness_bytes\":{},\"mosaic_bits_log2\":{l},\"mosaic_packed_elements\":{},\"mosaic_components\":{},\"queries\":{},\"log_inv_rate\":{},\"mosaic_dims\":{:?},\"base_relations\":[",
        t*w_vars as u64/8, 1u64<<(l-7), mosaic.n_components(), params.queries, params.log_inv_rate, params.dims.iter().map(|&(a,b)| [a,b]).collect::<Vec<_>>());
    for (i,(name,r)) in [("bin",&dual.bin.base),("fld",&dual.fld.base)].iter().enumerate() {
        let nnz=r.a.entries.len()+r.b.entries.len()+r.c.entries.len();
        println!("{}{{\"name\":\"{name}\",\"base_rows\":{},\"nnz_abc\":{nnz},\"nnz_abc_times_T\":{},\"outer_rounds\":{},\"inner_column_rounds\":{}}}",if i==0{""}else{","},r.m(),t*nnz as u64,log_t as usize+r.log_m,r.log_m);
    }
    println!("],\"segments\":[");
    for (i,s) in layout.segs.iter().enumerate() {
        println!("{}{{\"name\":\"{:?}\",\"width_bits\":{},\"alloc_bits\":{},\"logical_bits\":{}}}",if i==0{""}else{","},s.id,s.width,s.alloc,t*s.width as u64);
    }
    println!("],\"aux_components\":[");
    for (i,(code,log_len)) in extra.iter().enumerate() {
        println!("{}{{\"code\":{code},\"log_len\":{log_len},\"logical_bits\":{}}}",if i==0{""}else{","},1u64<<log_len);
    }
    println!("]}}");
}
