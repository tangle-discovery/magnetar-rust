// erc20-transfer: checked transfer of `amount` from `from` to `to`.
// from/to/amount/allowance = LE256 of the seed rotated left 0/8/16/24 bytes.
// Emit LE64(success) || LE256(from) || LE256(to).
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words, u256_add, u256_ge, u256_sub, U256};

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let [a, b, c, d] = read_seed_words();
    // limb rotations = byte rotations by 8/16/24
    let from: U256 = [a, b, c, d];
    let to: U256 = [b, c, d, a];
    let amount: U256 = [c, d, a, b];

    // checked transfer: success iff from >= amount AND to+amount < 2^256
    let success = u256_ge(&from, &amount) && u256_add(&to, &amount).1 == 0;
    let (mf, mt) = if success {
        (u256_sub(&from, &amount).0, u256_add(&to, &amount).0)
    } else {
        (from, to)
    };
    emit_le64(success as u64);
    let mut i = 0usize;
    while i < 4 {
        emit_le64(mf[i]);
        i += 1;
    }
    let mut j = 0usize;
    while j < 4 {
        emit_le64(mt[j]);
        j += 1;
    }
    exit0()
}
