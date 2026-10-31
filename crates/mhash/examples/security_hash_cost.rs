//! Primitive migration cost, not a whole-prover benchmark or security certificate.
use std::hint::black_box;
use std::time::Instant;

fn bench<const N: usize>(name: &str, input: &[u8], count: usize, hash: fn(&[u8]) -> [u8; N]) {
    let mut sink = 0u8;
    for _ in 0..100 {
        sink ^= black_box(hash(black_box(input)))[0];
    }
    let start = Instant::now();
    for _ in 0..count {
        sink ^= black_box(hash(black_box(input)))[0];
    }
    let ns = start.elapsed().as_nanos();
    println!("{name},{},{count},{ns},{sink}", input.len());
}

fn main() {
    println!("hash,input_bytes,iterations,total_nanoseconds,sink");
    // Challenge frame; old/new Merkle node frames; leaf frames for nu=6/8.
    for len in [53usize, 65, 69, 85, 97, 129, 1033, 4105] {
        let input: Vec<u8> = (0..len).map(|i| i as u8).collect();
        for _ in 0..3 {
            bench("sha256", &input, 20_000, mhash::sha256);
            bench("sha3_384", &input, 20_000, mhash::sha3_384);
            bench("sha3_512", &input, 20_000, mhash::sha3_512);
        }
    }
}
