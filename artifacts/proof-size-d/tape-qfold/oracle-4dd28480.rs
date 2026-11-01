//! Dense F256 reference for public-I/O lookup q rounds, after b is bound.
//! This is a small construction oracle, not a production Tape prover or timer.
//!
//! Build after `cargo build --release --offline --locked -p mfield`:
//! rustc --edition=2021 -O -C panic=abort -L dependency=target/release/deps \
//!   --extern mfield=target/release/libmfield.rlib \
//!   benches/tape-publicio-pair-reference.rs -o <output>
//! Input address bits and query points are LSB-first. Row/lane coordinates
//! remain Boolean during this phase. Arbitrary F256 row weights include the
//! mask and equality weights. No Boolean-endpoint sparsity rule is used.

use mfield::tower256::F256 as F;

type Poly = [F; 3];

fn constant(x: F) -> Poly {
    [x, F::ZERO, F::ZERO]
}

fn add(a: Poly, b: Poly) -> Poly {
    [a[0].add(b[0]), a[1].add(b[1]), a[2].add(b[2])]
}

fn mul(a: Poly, b: Poly) -> Poly {
    let mut out = [F::ZERO; 5];
    for i in 0..3 {
        for j in 0..3 {
            out[i + j] = out[i + j].add(a[i].mul(b[j]));
        }
    }
    assert_eq!(out[3], F::ZERO, "reference polynomial exceeds degree two");
    assert_eq!(out[4], F::ZERO, "reference polynomial exceeds degree two");
    [out[0], out[1], out[2]]
}

fn at(p: Poly, x: F) -> F {
    p[0].add(x.mul(p[1].add(x.mul(p[2]))))
}

fn bit(x: bool) -> F {
    if x { F::ONE } else { F::ZERO }
}

// A full MLE fold with formal X as one coordinate. All other coordinates
// are constants. Keeping coefficients makes mixed-zero pairs observable.
fn mle(table: &[F], point: &[Poly]) -> Poly {
    assert_eq!(table.len(), 1usize << point.len());
    let mut values: Vec<Poly> = table.iter().map(|&x| constant(x)).collect();
    for &x in point {
        let half = values.len() / 2;
        for i in 0..half {
            let left = values[2 * i];
            let right = values[2 * i + 1];
            values[i] = add(left, mul(x, add(left, right)));
        }
        values.truncate(half);
    }
    values[0]
}

/// Exhaustive q-cube oracle. Returns complete round coefficients and the
/// final value. The size cap deliberately prevents a production-sized run.
pub fn dense_rounds(
    table: &[F], addresses: &[usize], weights: &[F], challenges: &[F],
) -> (Vec<[F; 3]>, F) {
    assert!(table.len().is_power_of_two());
    let a = table.len().trailing_zeros() as usize;
    assert!(a <= 8, "dense reference is restricted to small fixtures");
    assert!(addresses.len() <= 64);
    assert_eq!(addresses.len(), weights.len());
    assert_eq!(challenges.len(), a);
    assert!(addresses.iter().all(|&address| address < table.len()));
    let mut claim = F::ZERO;
    for (&address, &weight) in addresses.iter().zip(weights) {
        claim = claim.add(weight.mul(table[address]));
    }
    let mut rounds = Vec::with_capacity(a);
    for round in 0..a {
        let mut polynomial = constant(F::ZERO);
        // Enumerate the entire still-Boolean suffix; do not select it from
        // an address, skip endpoints, or assume random points are Boolean.
        for suffix in 0..1usize << (a - round - 1) {
            let mut point: Vec<Poly> = challenges[..round].iter()
                .map(|&x| constant(x)).collect();
            point.push([F::ZERO, F::ONE, F::ZERO]);
            for k in round + 1..a {
                point.push(constant(bit((suffix >> (k - round - 1)) & 1 != 0)));
            }
            let public_value = mle(table, &point);
            for (&address, &weight) in addresses.iter().zip(weights) {
                let mut term = mul(constant(weight), public_value);
                for (k, &q) in point.iter().enumerate() {
                    let address_bit = bit((address >> k) & 1 != 0);
                    term = mul(term, add(q, constant(F::ONE.add(address_bit))));
                }
                polynomial = add(polynomial, term);
            }
        }
        assert_eq!(at(polynomial, F::ZERO).add(at(polynomial, F::ONE)), claim,
                   "q-round endpoint sum differs from incoming claim");
        claim = at(polynomial, challenges[round]);
        rounds.push(polynomial);
    }
    let point: Vec<Poly> = challenges.iter().map(|&x| constant(x)).collect();
    let public_final = mle(table, &point)[0];
    let mut direct = F::ZERO;
    for (&address, &weight) in addresses.iter().zip(weights) {
        let mut term = weight.mul(public_final);
        for (k, &q) in challenges.iter().enumerate() {
            term = term.mul(F::ONE.add(q).add(bit((address >> k) & 1 != 0)));
        }
        direct = direct.add(term);
    }
    assert_eq!(claim, direct, "final q contraction differs from direct relation");
    (rounds, claim)
}

struct FixtureRng(u64);
impl FixtureRng {
    fn word(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn field(&mut self) -> F {
        let mut bytes = [0u8; 32];
        for chunk in bytes.chunks_exact_mut(8) {
            chunk.copy_from_slice(&self.word().to_le_bytes());
        }
        F::from_canonical_bytes(bytes)
    }
}

/// Deterministic benchmark fixtures only; this is not a challenge sampler.
pub fn fixture(a: usize, rows: usize, seed: u64) -> (Vec<F>, Vec<usize>, Vec<F>, Vec<F>) {
    assert!(a <= 8 && rows <= 64 && seed != 0);
    let mut rng = FixtureRng(seed);
    let table: Vec<F> = (0..1usize << a)
        .map(|i| { let x = rng.field(); if i % 5 == 4 { F::ZERO } else { x } }).collect();
    let addresses: Vec<usize> = (0..rows).map(|_| rng.word() as usize % table.len()).collect();
    let weights: Vec<F> = (0..rows)
        .map(|i| { let x = rng.field(); if i % 4 == 3 { F::ZERO } else { x } }).collect();
    let challenges: Vec<F> = (0..a).map(|_| rng.field()).collect();
    assert!(challenges.iter().all(|&x| x != F::ZERO && x != F::ONE));
    (table, addresses, weights, challenges)
}

fn hex(x: F) -> String {
    x.canonical_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

fn self_check() {
    let mut non_boolean = [0u8; 32];
    non_boolean[0] = 2;
    let challenge = F::from_canonical_bytes(non_boolean);
    let (rounds, final_value) = dense_rounds(
        &[F::ZERO, F::ONE], &[0], &[F::ONE], &[challenge]);
    assert_eq!(rounds, vec![[F::ZERO, F::ONE, F::ONE]]);
    assert_eq!(at(rounds[0], F::ZERO), F::ZERO);
    assert_eq!(at(rounds[0], F::ONE), F::ZERO);
    assert_ne!(final_value, F::ZERO,
               "mixed-zero endpoints must not erase the degree-two polynomial");
    let mut fixtures = 1;
    for a in 0..=5 {
        for rows in [0, 1, 7] {
            for seed in [0x5eed_a11_u64, 0xc0ff_ee_u64] {
                let (table, addresses, weights, challenges) = fixture(a, rows, seed);
                dense_rounds(&table, &addresses, &weights, &challenges);
                fixtures += 1;
            }
        }
    }
    println!("DENSE_PAIR_REFERENCE_PASS fixtures={fixtures} mixed_zero=1; complete_F256_coefficients; scope=q_round_kernel_only");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 1 || args.as_slice().get(1).map(String::as_str) == Some("--self-check") {
        self_check();
    } else {
        assert!(args.len() == 5 && args[1] == "--fixture",
                "usage: --self-check | --fixture <address-bits> <rows> <decimal-seed>");
        let a: usize = args[2].parse().expect("address bits");
        let rows: usize = args[3].parse().expect("rows");
        let seed: u64 = args[4].parse().expect("decimal seed");
        let (table, addresses, weights, challenges) = fixture(a, rows, seed);
        let (rounds, final_value) = dense_rounds(&table, &addresses, &weights, &challenges);
        println!("FIXTURE a={a} rows={rows} seed={seed}");
        for (i, p) in rounds.iter().enumerate() {
            println!("ROUND {i} {} {} {}", hex(p[0]), hex(p[1]), hex(p[2]));
        }
        println!("FINAL {}", hex(final_value));
    }
}
