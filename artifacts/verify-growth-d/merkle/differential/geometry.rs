//! Exact loaded ELF geometry, independent of proof timing.
fn main() -> Result<(),String> {
    for path in std::env::args().skip(1) {
        let image=std::fs::read(&path).map_err(|e|e.to_string())?;
        let p=mvm::elf::load(&image).map_err(|e|e.to_string())?;
        let exp=mvm::virt::expand(&p).map_err(|e|e.to_string())?;
        let ram=mprove::preprocess::ram0_word_list(&p)?;
        let data_bytes:usize=p.dsegs.iter().map(|(_,b)|b.len()).sum();
        println!("{{\"path\":{path:?},\"elf_bytes\":{},\"data_segment_bytes\":{},\"a_rom\":{},\"ram0_words\":{},\"ram0_word_log\":{}}}",image.len(),data_bytes,exp.a_rom,ram.len(),ram.len().trailing_zeros());
    }
    Ok(())
}
