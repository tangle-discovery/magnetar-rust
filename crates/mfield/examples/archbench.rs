//! mfield arch bench: dispatched K::mul (PCLMULQDQ on x86_64, PMULL on
//! aarch64-with-FEAT_PMULL, portable otherwise) vs the shipped portable
//! path (mul_portable — what aarch64 runs when no fast path exists), same
//! operands, so the value of the instruction-level path can be stated as a
//! ratio on any host. The portable-vs-instruction ratio measured on x86_64
//! is the honest basis for PROJECTING the aarch64 PMULL speedup (PMULL.1Q
//! and PCLMULQDQ are the same primitive class); it is a projection, not an
//! aarch64 measurement.
//!
//! Run: cargo run --release --offline -p mfield --example archbench

use mfield::K;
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

fn bench(name: &str, n: usize, f: impl Fn(usize) -> u128, sink: &mut u128) -> f64 {
    let t = Instant::now();
    for i in 0..n {
        *sink ^= f(i);
    }
    let d = t.elapsed().as_nanos() as f64 / n as f64;
    println!("{name:28} {d:8.2} ns/op",);
    d
}

fn main() {
    let n: usize = 1 << 21; // 2 Mi elements, matching examples/bench.rs
    let mut rng = Xorshift128(0xC0FF_EE01_DEAD_BEEF_1234_5678_9ABC_DEF0);
    let a: Vec<K> = (0..n).map(|_| K(rng.next())).collect();
    let b: Vec<K> = (0..n).map(|_| K(rng.next())).collect();
    println!(
        "mfield archbench: n={n} elements, clmul_available={}",
        mfield::clmul_available()
    );
    let mut sink = 0u128;
    let d_fast = bench(
        "mul (dispatched arch path)",
        n,
        |i| black_box(black_box(a[i]).mul(black_box(b[i]))).0,
        &mut sink,
    );
    let d_portable = bench(
        "mul_portable (fallback)",
        n,
        |i| mfield::mul_portable(black_box(a[i].0), black_box(b[i].0)),
        &mut sink,
    );
    // The full K-mul fallback also pays the reduction, so compare the
    // complete portable primitive against the complete dispatched one.
    let d_portable_k = bench(
        "mul portable + reduce (=K fallback)",
        n,
        |i| K(mfield::mul_portable(black_box(a[i].0), black_box(b[i].0))).0,
        &mut sink,
    );
    println!(
        "ratio portable/dispatched: {:.2}x (full-primitive) / {:.2}x (wide-mul only)",
        d_portable_k / d_fast,
        d_portable / d_fast
    );
    println!("sink={}", sink & 1);
}
