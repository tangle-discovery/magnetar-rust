// erc20-mixed-block: balances [from,to,amount,allowance]; for i=0..8
// transfer seed[i] from account i%4 to (i+1)%4 with the checked rules.
// Emit LE64(status_mask) || four LE256 balances.
#![no_std]
#![no_main]

#[path = "../common/mod.rs"]
mod common;

use common::{emit_le64, exit0, read_seed_words, u256_add, u256_ge, u256_sub, U256};

static mut BAL: [U256; 4] = [[0; 4]; 4];

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let [a, b, c, d] = read_seed_words();
    let mut seed_bytes = [0u8; 32];
    let words = [a, b, c, d];
    let mut k = 0usize;
    while k < 4 {
        let w = words[k];
        seed_bytes[k * 8] = w as u8;
        seed_bytes[k * 8 + 1] = (w >> 8) as u8;
        seed_bytes[k * 8 + 2] = (w >> 16) as u8;
        seed_bytes[k * 8 + 3] = (w >> 24) as u8;
        seed_bytes[k * 8 + 4] = (w >> 32) as u8;
        seed_bytes[k * 8 + 5] = (w >> 40) as u8;
        seed_bytes[k * 8 + 6] = (w >> 48) as u8;
        seed_bytes[k * 8 + 7] = (w >> 56) as u8;
        k += 1;
    }

    unsafe {
        BAL[0] = [a, b, c, d]; // from
        BAL[1] = [b, c, d, a]; // to
        BAL[2] = [c, d, a, b]; // amount
        BAL[3] = [d, a, b, c]; // allowance

        let mut mask = 0u64;
        let mut i = 0usize;
        while i < 8 {
            let amt: U256 = [seed_bytes[i] as u64, 0, 0, 0];
            let f = i & 3;
            let t = (i + 1) & 3;
            // checked transfer against current balances
            let bal_f = BAL[f];
            let bal_t = BAL[t];
            if u256_ge(&bal_f, &amt) && u256_add(&bal_t, &amt).1 == 0 {
                BAL[f] = u256_sub(&bal_f, &amt).0;
                BAL[t] = u256_add(&bal_t, &amt).0;
                mask |= 1 << i;
            }
            i += 1;
        }

        emit_le64(mask);
        let mut j = 0usize;
        while j < 4 {
            let mut l = 0usize;
            while l < 4 {
                emit_le64(BAL[j][l]);
                l += 1;
            }
            j += 1;
        }
    }
    exit0()
}
