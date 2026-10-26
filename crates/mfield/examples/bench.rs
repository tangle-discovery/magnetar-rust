//! mfield micro-benchmarks: mul, add, square, frob(1), inv.
//!
//! Run: cargo run --release --offline -p mfield --example bench
//!
//! Single-threaded; >= 2^20 random elements from a fixed-seed xorshift128
//! generator. Prints ns/op per operation. The fold-into-sink pattern plus
//! std::hint::black_box keeps the ops from being optimized away.

use mfield::{tower256::F256, K};
use std::hint::black_box;
use std::time::Instant;

struct Xorshift128(u128);

impl Xorshift128 {
    fn next(&mut self) -> u128 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn bench(name: &str, n: usize, f: impl Fn(usize) -> u128, sink: &mut u128) {
    let t = Instant::now();
    for i in 0..n {
        *sink ^= f(i);
    }
    let d = t.elapsed().as_nanos() as f64 / n as f64;
    println!("{name:10} {d:8.2} ns/op",);
}

fn main() {
    let n: usize = 1 << 21; // 2 Mi elements (>= 2^20)
    let mut rng = Xorshift128(0xC0FF_EE01_DEAD_BEEF_1234_5678_9ABC_DEF0);
    let a: Vec<K> = (0..n).map(|_| K(rng.next())).collect();
    let b: Vec<K> = (0..n).map(|_| K(rng.next())).collect();
    let fa: Vec<F256> = (0..n)
        .map(|_| F256 {
            lo: K(rng.next()),
            hi: K(rng.next()),
        })
        .collect();
    let fb: Vec<F256> = (0..n)
        .map(|_| F256 {
            lo: K(rng.next()),
            hi: K(rng.next()),
        })
        .collect();

    println!(
        "mfield bench: n={n} elements, clmul_available={}",
        mfield::clmul_available()
    );

    let mut sink = 0u128;

    bench(
        "add",
        n,
        |i| black_box(black_box(a[i]).add(black_box(b[i]))).0,
        &mut sink,
    );
    bench(
        "mul",
        n,
        |i| black_box(black_box(a[i]).mul(black_box(b[i]))).0,
        &mut sink,
    );
    bench(
        "square",
        n,
        |i| black_box(black_box(a[i]).square()).0,
        &mut sink,
    );
    bench(
        "frob(1)",
        n,
        |i| black_box(black_box(a[i]).frob(1)).0,
        &mut sink,
    );
    bench(
        "inv",
        n,
        |i| {
            let x = if a[i].is_zero() { K::ONE } else { a[i] };
            black_box(black_box(x).inv()).0
        },
        &mut sink,
    );

    let fold = |v: F256| v.lo.0 ^ v.hi.0;
    bench(
        "f256 mul",
        n,
        |i| fold(black_box(black_box(fa[i]).mul(black_box(fb[i])))),
        &mut sink,
    );
    bench(
        "f256 square",
        n,
        |i| fold(black_box(black_box(fa[i]).square())),
        &mut sink,
    );
    bench(
        "f256 inv",
        n,
        |i| {
            let x = if fa[i].is_zero() { F256::ONE } else { fa[i] };
            fold(black_box(black_box(x).inv()))
        },
        &mut sink,
    );

    println!("sink = {sink:#x} (keeps the loop alive)");
}
