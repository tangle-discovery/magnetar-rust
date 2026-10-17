// erc20-transfer-from: checked transfer that also requires
// allowance >= amount and decrements it on success.
// Emit LE64(success) || LE256(from) || LE256(to) || LE256(allowance).
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words, u256_add, u256_ge, u256_sub, U256};

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let [a, b, c, d] = read_seed_words();
    let from: U256 = [a, b, c, d];
    let to: U256 = [b, c, d, a];
    let amount: U256 = [c, d, a, b];
    let allowance: U256 = [d, a, b, c];

    let success = u256_ge(&from, &amount)
        && u256_add(&to, &amount).1 == 0
        && u256_ge(&allowance, &amount);
    let (mf, mt, ma) = if success {
        (
            u256_sub(&from, &amount).0,
            u256_add(&to, &amount).0,
            u256_sub(&allowance, &amount).0,
        )
    } else {
        (from, to, allowance)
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
    let mut k = 0usize;
    while k < 4 {
        emit_le64(ma[k]);
        k += 1;
    }
    exit0()
}
