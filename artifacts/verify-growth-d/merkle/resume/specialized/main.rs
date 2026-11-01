// Full two-level SHA256 Merkle path, with word inputs and constant padding.
// No seed-dependent hash state or output is precomputed.
#![no_std]
#![no_main]

#[path = "../../../../../guests/src/common/mod.rs"]
mod common;
mod words;

use common::{emit_le64, exit0, read_seed_words};

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let input = read_seed_words();
    let mut seed = [0u32; 8];
    for i in 0..4 {
        seed[2*i] = (input[i] as u32).swap_bytes();
        seed[2*i+1] = ((input[i] >> 32) as u32).swap_bytes();
    }
    let prefix = words::seed_prefix(&seed);
    let mut h = words::hash_seed::<0x80000000,256>(&seed, &prefix);
    {
        let s = words::hash_seed::<8388608,264>(&seed, &prefix);
        let mut pair = [0u32;16];
        let (left,right) = if (input[0] >> 0) & 1 == 1 { (&s,&h) } else { (&h,&s) };
        pair[..8].copy_from_slice(left);
        pair[8..].copy_from_slice(right);
        let mut state = words::compress_pair(&pair);
        words::compress_padding(&mut state);
        h=state;
    }
    {
        let s = words::hash_seed::<25165824,264>(&seed, &prefix);
        let mut pair = [0u32;16];
        let (left,right) = if (input[0] >> 1) & 1 == 1 { (&s,&h) } else { (&h,&s) };
        pair[..8].copy_from_slice(left);
        pair[8..].copy_from_slice(right);
        let mut state = words::compress_pair(&pair);
        words::compress_padding(&mut state);
        h=state;
    }
    for i in 0..4 {
        emit_le64(h[2*i].swap_bytes() as u64 | ((h[2*i+1].swap_bytes() as u64) << 32));
    }
    exit0()
}
