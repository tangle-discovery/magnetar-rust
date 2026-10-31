// Read-only consumer of the incumbent implementation. No PCS implementation here.
use mpcs::params::{params_for_log_len, partial_levels, provable_bits};
use mpcs::commit::LigeritoParams;
fn opening(name: &str, p: &LigeritoParams) {
    for (i, &(mu, nu)) in p.dims.iter().enumerate() {
        let cols = 1u64 << (nu + u32::from(i > 0));
        let rows = 1u64 << (mu + p.log_inv_rate);
        let symbols = rows * cols;
        let q = (p.queries as u64).min(rows);
        // Bytes of SHA256 input, before padding, including leaf index and tags.
        let leaf_bytes = rows * (9 + 16 * cols);
        let node_bytes = (rows - 1) * 65;
        // SHA256 compressions; a padded leaf length is ceil((len+9)/64).
        let compressions = rows * ((9 + 16 * cols + 9 + 63) / 64) + 2 * (rows - 1);
        println!("level,{name},{i},{mu},{nu},{cols},{rows},{symbols},{leaf_bytes},{node_bytes},{compressions},{q},{},{}",
                 q * (mu + p.log_inv_rate) as u64 * 32, mu as u64 * symbols / 2);
    }
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--query-envelope") {
        let n: u32 = args[2].parse().unwrap();
        let p = params_for_log_len(n);
        let levels = p.dims.len();
        let zero = mfield::tower256::F256::ZERO;
        let proof = mpcs::evalarg::LigeritoProof {
            roots: vec![[0u8;32]; levels-1],
            rows: vec![Vec::new();levels], paths: vec![Vec::new();levels],
            rounds:vec![[zero;3];p.dims[0].0 as usize],w:zero,
        };
        let mut tr=mhash::Transcript::new("pcs-envelope-audit");
        println!("QUERY_ENVELOPE n={n} dims={:?} rows={} u32_rows={}",p.dims,1usize<<(p.dims[0].0+3),(1usize<<(p.dims[0].0+3)) as u32);
        let accepted=mpcs::evalarg::verify(&p,&[0u8;32],&vec![zero;n as usize],zero,&proof,&mut tr);
        println!("QUERY_ENVELOPE_RETURN accepted={accepted}");
        assert!(!accepted);
        return;
    }
    println!("kind,name,level,mu,nu,physical_cols,leaves,encoded_symbols,leaf_hash_bytes,node_hash_bytes,sha256_compressions,queries,path_bytes,butterfly_slots");
    for (name,a,lt,lq,lw) in [("fib20",6,20,3,7),("wide_rom20",15,20,3,7),("tape20",6,20,16,7)] {
        let extra = mprove::c3::stage_extra_lens(lt,lq,a);
        let (ml,_,l) = mprove::pcs::mosaic_layout_for(a,lt,&extra).unwrap();
        let bits = 1u64 << l;
        let used: u64 = (0..ml.n_components()).map(|i|1u64<<ml.log_len(i)).sum();
        println!("geometry,{name},a_rom={a},log_t={lt},log_output={lq},log_ram_words={lw},l={l},logical_bits={bits},component_bits={used},packed_f128={},packed_bytes={},f256_pairs={},components={}",bits/128,bits/8,bits/256,ml.n_components());
        let g = params_for_log_len((l-7) as u32);
        let width = mvm::rom::RomRow::width_bits(a).next_power_of_two();
        let rom_log = ((1usize<<a)*width).max(1<<13).trailing_zeros();
        let rom = params_for_log_len(rom_log-7);
        let ram = params_for_log_len(lw-1);
        let levels = partial_levels(&g)+partial_levels(&rom)+partial_levels(&ram);
        let bits = provable_bits(g.queries,g.log_inv_rate)-(levels as f64).log2();
        println!("security,{name},g_n={},rom_n={},ram_n={},partial_levels={levels},query_union_bits={bits:.12},g_dims={:?}",l-7,rom_log-7,lw-1,g.dims);
        opening(&format!("{name}_G"), &g);
        opening(&format!("{name}_ROM"), &rom);
        opening(&format!("{name}_RAM0"), &ram);
    }
    for n in [6,7,17,23,24,25,26,27,31,33,36] {
        let p=params_for_log_len(n);
        println!("params,n={n},basis={:?},dims={:?},partial={}",p.basis,p.dims,partial_levels(&p));
    }
    let corner=[params_for_log_len(36),params_for_log_len(31),params_for_log_len(33)];
    let levels:usize=corner.iter().map(partial_levels).sum();
    assert_eq!(levels,10);
    assert!(mprove::pcs::check_derived_proof_union(&corner.iter().collect::<Vec<_>>()).is_ok());
    let hostile=[params_for_log_len(36),params_for_log_len(36),params_for_log_len(31),params_for_log_len(33)];
    assert!(mprove::pcs::check_derived_proof_union(&hostile.iter().collect::<Vec<_>>()).is_err());
    println!("AUDIT_GEOMETRY_OK corner=10 hostile=14_rejected");
}
