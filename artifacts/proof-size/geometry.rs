//! Source-linked geometry diagnostic; contains no proving or verifier changes.
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let bytes = std::fs::read(&args[1]).unwrap();
    let vk = mprove::wire::Vk::from_bytes(&bytes).unwrap();
    let log_t: u32 = args[2].parse().unwrap();
    let log_output: u32 = args[3].parse().unwrap();
    let extras = mprove::c3::stage_extra_lens(log_t, log_output, vk.log_rows_rom);
    let (layout, codes, l) = mprove::pcs::mosaic_layout_for(vk.log_rows_rom, log_t, &extras).unwrap();
    println!("GEOMETRY log_t={log_t} log_output={log_output} a_rom={} cols_rom={} log_ram_words={} G_bits_log={l} packed_log={} components={}",
        vk.log_rows_rom, vk.cols_rom, vk.log_words_ram, l - 7, layout.n_components());
    for (i, code) in codes.iter().enumerate() {
        println!("COMPONENT code={code} log_bits={}", layout.log_len(i));
    }
}
