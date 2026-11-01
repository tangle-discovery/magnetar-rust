//! Independent hand-enumerated operands, including killed threads and bypasses.
use mfield::{K, tower256::F256 as F, field_counter as c};
use std::hint::black_box as b;
fn main() {
    if std::env::args().any(|s| s == "overflow") {
        c::overflow_control(); c::snapshot("overflow_control"); return;
    }
    let a=F{lo:K(7),hi:K(11)};
    let d=F{lo:K(13),hi:K(17)};
    b(b(F::ZERO).mul(b(a)));
    b(b(F::ONE).mul(b(a)));
    b(b(F::from_k(K(7))).mul(b(F::from_k(K(13)))));
    b(b(F::from_k(K(7))).mul(b(a)));
    b(b(a).mul(b(d)));
    b(b(K(23)).mul(b(K(29))));
    for t in 0..9 {b(b(a).mul_small(b(t)));}
    let src=[K::ZERO,K::ONE,K(2),K(3),K(4)];
    let mut dst=[K::ZERO;5];
    K::addmul_slice(b(K::ZERO),b(&src),b(&mut dst));
    K::addmul_slice(b(K(5)),b(&src),b(&mut dst));
    let mut buf=[K(19);16];
    mfield::intrinsics::bf_pair4(b([0,1,2,3]), mfield::intrinsics::BfTail::One,b(&mut buf),2);
    // Thirty-two short-lived std workers and live Rayon-like pool lifetime:
    // retained registry must count every worker after its thread is destroyed.
    std::thread::scope(|s| {
        for _ in 0..32 {s.spawn(|| {b(b(K(31)).mul(b(K(37))));});}
    });
    c::snapshot("controls");
    c::snapshot("cli_exit");
}
