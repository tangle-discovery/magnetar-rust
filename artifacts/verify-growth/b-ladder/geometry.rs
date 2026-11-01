//! Read-only active construction geometry, no proof production or parameter edits.
use mpcs::params::{params_for_log_len, params_for_log_len_lagrange, modeled_bytes_per_opening};
use mprove::{c3, pcs, wire::Vk};
fn main() {
    let a: Vec<String> = std::env::args().collect();
    assert_eq!(a.len(), 4, "geometry VK LOG_T OUTPUT_BYTES");
    let vk = Vk::from_bytes(&std::fs::read(&a[1]).unwrap()).unwrap();
    let lt: u32 = a[2].parse().unwrap();
    let out: usize = a[3].parse().unwrap();
    let extra = c3::stage_extra_lens(lt, out.max(1).next_power_of_two().trailing_zeros(), vk.log_rows_rom);
    let (_,_,l) = pcs::mosaic_layout_for(vk.log_rows_rom, lt, &extra).unwrap();
    let rom_bits_log = (vk.log_rows_rom + vk.cols_rom.next_power_of_two().trailing_zeros()).max(13);
    for (name,n,tensor) in [("G",(l-7) as u32,true),
        ("ROM",rom_bits_log-7,false),("RAM0",vk.log_words_ram-1,false)] {
        let p = if tensor { params_for_log_len(n) } else { params_for_log_len_lagrange(n) };
        let sum_mu: u64 = p.dims.iter().map(|&(mu,_)| mu as u64).sum();
        let domain: u64 = p.dims.iter().map(|&(mu,_)| 1u64 << mu).sum();
        println!("lt={lt} argument={name} packed_log={n} basis={:?} dims={:?} S={} inv_rate={} modeled_open_bytes={} terminal_tensor_factors={} terminal_lagrange_domain_points={}",
            p.basis,p.dims,p.queries,1u64 << p.log_inv_rate,modeled_bytes_per_opening(&p),
            if tensor {p.queries as u64*sum_mu} else {0},if tensor {0} else {domain});
    }
}
