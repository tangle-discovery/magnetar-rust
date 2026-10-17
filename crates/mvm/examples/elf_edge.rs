//! REFEREE: ELF loader edge probes + instruction_word wrap-panic demo.
use mvm::elf::{self, testutil, PF_R, PF_X};

fn main() {
    // 1. instruction_word wrap: pc = base - 4 (aligned) with X seg at 0x2000.
    let segs = vec![(0x2000u32, PF_X | PF_R, 0x73u32.to_le_bytes().to_vec())];
    let prog = elf::load(&testutil::build_test_elf(0x2000, &segs)).unwrap();
    // pc 0x1ffc is OUTSIDE the X segment; correct answer: None. Actual: ?
    // NOTE: instruction_word(0x1ffc) PANICS (elf.rs:84, index 4294967292) —
    // documented in the referee report; not called here so the rest runs.
    println!("instruction_word(base-3) = {:?}", prog.instruction_word(0x1ffd));

    // 2. Loader rejections worth pinning for fresh ELFs.
    fn mk(entry: u32, segs: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
        testutil::build_test_elf(entry, segs)
    }
    println!("overlap rejected: {:?}", elf::load(&mk(0x1000, &[
        (0x1000, PF_X | PF_R, vec![0x73, 0, 0, 0]),
        (0x1002, PF_R, vec![1, 2, 3, 4]),
    ])).err());
    println!("vaddr overflow rejected: {:?}", elf::load(&mk(0x1000, &[
        (0xffff_fff0u32, PF_R, vec![0u8; 32]),
    ])).err());
    println!("entry misaligned accepted?: {:?}", elf::load(&mk(0x1001, &[
        (0x1000, PF_X | PF_R, vec![0x13u8, 0x01, 0x01, 0x93]),
    ])).map(|p| p.entry));
    // 3. X segment whose word straddles the segment end must not fetch
    //    (ximgs zero-pad to memsz; build_test_elf pads filesz==memsz, so make
    //    a 5-byte X segment: last byte unusable).
    let prog2 = elf::load(&mk(0x1000, &[
        (0x1000, PF_X | PF_R, vec![0x13u8, 0x01, 0x01, 0x93, 0x73]),
    ])).unwrap();
    println!("word at 0x1004 (5-byte X seg) = {:?}", prog2.instruction_word(0x1004));
}
