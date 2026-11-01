// Exhaustively validate both16-bit table domains against scalar FIPS functions.
#![allow(dead_code)]
include!("word_sha.rs");
fn reference(x:u32)->[u32;2] {
    [x.rotate_right(7)^x.rotate_right(18)^(x>>3),
     x.rotate_right(17)^x.rotate_right(19)^(x>>10)]
}
#[test]
fn all_halfword_entries() {
    for shift in [0,16] {
        for v in 0..65536u32 {assert_eq!(small_both(v<<shift),reference(v<<shift));}
    }
    // Each complete input decomposes uniquely into these two halfwords.
    // XOR linearity of the FIPS shifts/rotates then proves all2^32 inputs.
}
#[test]
fn million_combined_words() {
    let mut x=0x517ae628u32;
    for _ in 0..1_000_000 {x^=x<<13;x^=x>>17;x^=x<<5;assert_eq!(small_both(x),reference(x));}
}
