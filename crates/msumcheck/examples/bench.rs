//! Bench: 2^20-term instance, products [[f1, f2, f3]] random.
//! (a) single-threaded prove; (b) parallel prove with the par_* helpers on
//! 8 threads. Asserts byte-identical round polynomials and final claims
//! between (a) and (b), then prints prove wall ms, per-round average ms and
//! M table-ops/s for both (ops = field multiplications; per half-index of a
//! round: (deg-1) bound muls for t>=2 plus (deg+1) product muls; per bind:
//! one mul per surviving entry per table). F256 engine (D6): all internal
//! arithmetic is tower-256.

use mfield::tower256::F256;
use mfield::K;
use msumcheck::{ChallengeSource, SumcheckBuilder};
use std::time::Instant;

const LOG: usize = 20;
const NFAC: u64 = 3;
const DEG: u64 = 3; // max factors per product
const THREADS: usize = 8;
const DOM: u32 = 0x100;

/// Deterministic xorshift challenge source (test-only): the F256 draw mixes
/// two stream steps (lo then hi).
struct Ts(u128);
impl ChallengeSource for Ts {
    fn absorb_bytes(&mut self, dom: u32, bytes: &[u8]) {
        // Fixed-challenge algebra oracle, deliberately not a Fiat-Shamir source.
        let _ = (dom, bytes);
    }

    fn challenge_field(&mut self, _dom: u32) -> K {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        K(self.0)
    }

    fn challenge_field256(&mut self, _dom: u32) -> F256 {
        let lo = self.challenge_field(_dom);
        let hi = self.challenge_field(_dom);
        F256 { lo, hi }
    }
}

fn random_tables(seed: u128) -> Vec<Vec<K>> {
    let mut s = seed;
    let mut next = move || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    (0..NFAC as usize)
        .map(|_| (0..(1usize << LOG)).map(|_| K(next())).collect())
        .collect()
}

fn prove_once(
    products: Vec<Vec<Vec<K>>>,
    threads: usize,
    seed: u128,
) -> (Vec<Vec<F256>>, Vec<Vec<F256>>, std::time::Duration) {
    let mut b = SumcheckBuilder::new(products);
    if threads > 1 {
        b = b.with_threads(threads);
    }
    let rounds = b.num_rounds();
    let mut ts = Ts(seed);
    let mut rps = Vec::with_capacity(rounds);
    let t0 = Instant::now();
    for round in 0..rounds {
        rps.push(b.round_polynomial());
        msumcheck::absorb_round(
            &mut ts,
            DOM,
            rounds,
            round,
            DEG as usize,
            rps.last().unwrap(),
        );
        let r = ts.challenge_field256(DOM);
        b.bind(r);
    }
    let finals = b.finish();
    (rps, finals, t0.elapsed())
}

fn ser(v: &[Vec<F256>]) -> Vec<Vec<u8>> {
    v.iter()
        .map(|p| p.iter().flat_map(|k| k.canonical_bytes()).collect())
        .collect()
}

fn main() {
    let tables = random_tables(0xBEDC_0001);
    let products = || vec![tables.clone()];

    let (rps_a, finals_a, dt_a) = prove_once(products(), 1, 0x5EED_AAAA);
    let (rps_b, finals_b, dt_b) = prove_once(products(), THREADS, 0x5EED_AAAA);

    assert_eq!(ser(&rps_a), ser(&rps_b), "round polynomials differ");
    assert_eq!(ser(&finals_a), ser(&finals_b), "final claims differ");
    println!(
        "determinism: 1-thread and {}-thread proves byte-identical",
        THREADS
    );

    // Field-multiplication count (see module comment).
    let per_half = (DEG + 1 - 2) * NFAC + (DEG + 1) * (NFAC - 1);
    let mut muls: u128 = 0;
    for r in 0..LOG {
        let len = 1u128 << (LOG - r);
        muls += (len / 2) * per_half as u128; // round polynomial
        muls += (len / 2) * NFAC as u128; // bind
    }

    let ms_a = dt_a.as_secs_f64() * 1e3;
    let ms_b = dt_b.as_secs_f64() * 1e3;
    println!(
        "single-threaded   : prove {:8.1} ms | per-round {:6.2} ms | {:7.1} M table-ops/s",
        ms_a,
        ms_a / LOG as f64,
        muls as f64 / 1e6 / dt_a.as_secs_f64()
    );
    println!(
        "parallel x{}       : prove {:8.1} ms | per-round {:6.2} ms | {:7.1} M table-ops/s",
        THREADS,
        ms_b,
        ms_b / LOG as f64,
        muls as f64 / 1e6 / dt_b.as_secs_f64()
    );
}
