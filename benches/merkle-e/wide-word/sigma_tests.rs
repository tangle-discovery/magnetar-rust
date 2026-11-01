// Compare the wide-word identities with independent u32 rotation expressions.
#![allow(dead_code)]
include!("word_sha.rs");
fn check(x:u32) {
    assert_eq!(big0(x),x.rotate_right(2)^x.rotate_right(13)^x.rotate_right(22));
    assert_eq!(big1(x),x.rotate_right(6)^x.rotate_right(11)^x.rotate_right(25));
    assert_eq!(small0(x),x.rotate_right(7)^x.rotate_right(18)^(x>>3));
    assert_eq!(small1(x),x.rotate_right(17)^x.rotate_right(19)^(x>>10));
}
#[test]
fn bit_basis_and_word_edges() {
    check(0);check(u32::MAX);check(1);check(0x7fffffff);check(0x80000000);check(0x80000001);
    for i in 0..32 {check(1u32<<i);check(!(1u32<<i));}
    // All four operations are linear over F2. Equality on zero and the32
    // basis vectors proves these identities for every32-bit word.
}
#[test]
fn million_extra_words() {
    let mut x=0x63ac91d7u32;
    for _ in 0..1_000_000 {x^=x<<13;x^=x>>17;x^=x<<5;check(x);}
}
