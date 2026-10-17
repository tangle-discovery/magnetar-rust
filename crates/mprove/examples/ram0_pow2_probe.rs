//! REFEREE: ram0_table non-pow2 panic probe (R4-m6). A guest whose data
//! image covers 65 u64 words (>64, not a power of two) reaches
//! mpcs::commit with a 65-element table; params_for_log_len(0) asserts
//! n >= 6 -> prover-side panic (rtable gets pow2-rounded, ram table does not).
use mvm::elf::{self, testutil, PF_R, PF_W, PF_X};

fn main() {
    // 65 words of data at 0x2000 (520 bytes), minimal X segment.
    let data = vec![0xABu8; 65 * 8];
    let elfb = testutil::build_test_elf(
        0x1000,
        &[
            (0x1000, PF_X | PF_R, 0x00000013u32.to_le_bytes().to_vec()),
            (0x2000, PF_R | PF_W, data),
        ],
    );
    let prog = elf::load(&elfb).expect("elf");
    let t = mprove::preprocess::ram0_table(&prog);
    println!("ram0_table length = {} (non-pow2 beyond the 64 minimum: {})", t.len(), t.len());
    // Now the full C3 preprocess path (this is expected to PANIC inside
    // mpcs::commit/params_for_log_len before returning):
    match mprove::preprocess::preprocess(&prog) {
        Ok(p) => println!("preprocess OK (log_words_ram = {}) — finding NOT reproduced", p.vk.log_words_ram),
        Err(e) => println!("preprocess returned Err: {e}"),
    }
}
