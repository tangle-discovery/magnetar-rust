//! mhash micro-benchmarks (std-only, fixed seed): SHA-256 throughput
//! (dispatched path: SHA-NI when available), Keccak-f[1600] rate,
//! SHA3-256/SHAKE256 throughput, Merkle tree build/open/verify, and
//! transcript challenge rate. Run: `cargo run -p mhash --example bench`.

use std::time::Instant;

use mhash::{
    keccak_f1600, merkle_open, merkle_root, merkle_verify, sha256, sha3_256, Shake256, Transcript,
};

fn mb_per_s(bytes: usize, secs: f64) -> f64 {
    bytes as f64 / 1e6 / secs
}

fn main() {
    // Deterministic buffer.
    let n = 1 << 26; // 64 MiB
    let buf: Vec<u8> = (0..n)
        .map(|i| (i as u128 * 0x9E37_79B9_7F4A_7C15 >> 88) as u8)
        .collect();

    let t = Instant::now();
    let mut acc = [0u8; 32];
    for chunk in buf.chunks(1 << 20) {
        let h = sha256(chunk);
        acc[0] ^= h[0];
    }
    let d = t.elapsed().as_secs_f64();
    println!(
        "sha256 (dispatched{}): {:.0} MiB/s [acc {:02x}]",
        if cfg!(target_arch = "x86_64") {
            " sha-ni if detected"
        } else {
            ""
        },
        mb_per_s(n, d),
        acc[0]
    );

    // Keccak-f[1600] permutations per second.
    let mut st = [0x243f_6a88_85a3_08d3u64; 25];
    let rounds = 200_000;
    let t = Instant::now();
    for _ in 0..rounds {
        keccak_f1600(&mut st);
    }
    let d = t.elapsed().as_secs_f64();
    println!(
        "keccak_f1600: {:.2} Mperm/s [acc {:016x}]",
        rounds as f64 / 1e6 / d,
        st[0]
    );

    // SHA3-256 / SHAKE256 throughput (136-byte rate).
    let m = 1 << 24; // 16 MiB
    let t = Instant::now();
    for chunk in buf[..m].chunks(1 << 20) {
        let h = sha3_256(chunk);
        acc[1] ^= h[1];
    }
    let d = t.elapsed().as_secs_f64();
    println!("sha3_256: {:.0} MiB/s [acc {:02x}]", mb_per_s(m, d), acc[1]);

    let mut sk = Shake256::new();
    let mut out = [0u8; 64];
    let t = Instant::now();
    sk.absorb(&buf[..m]);
    let mut sink = 0u8;
    for _ in 0..m / 64 {
        sk.squeeze(&mut out);
        sink ^= out[0];
    }
    let d = t.elapsed().as_secs_f64();
    println!(
        "shake256 absorb+squeeze: {:.0} MiB/s [sink {:02x}]",
        mb_per_s(m, d),
        sink
    );

    // Merkle: 2^12 leaves (open is stateless: rebuilds levels per call, O(n));
    // 2^16 root build gives the batch throughput.
    let leaves: Vec<[u8; 32]> = (0..1u64 << 16).map(|i| sha256(&i.to_le_bytes())).collect();
    let t = Instant::now();
    let _root = merkle_root(&leaves);
    let build = t.elapsed().as_secs_f64();
    let small: Vec<[u8; 32]> = leaves[..1 << 12].to_vec();
    let small_root = merkle_root(&small);
    let t = Instant::now();
    let mut ok = 0;
    for i in 0..512usize {
        let p = merkle_open(&small, i);
        ok += merkle_verify(&small_root, i, &small[i], &p) as u32;
    }
    let d = t.elapsed().as_secs_f64();
    println!(
        "merkle: 2^16 root build {:.0} ms ({:.0} MiB/s of leaf hashes); stateless open+verify {:.0} opens/s ({}/512 ok)",
        build * 1e3,
        mb_per_s(16 * (1 << 16), build),
        512.0 / d,
        ok
    );

    // Transcript challenges.
    let mut ts = Transcript::new("bench");
    let mut vs = Vec::new();
    let t = Instant::now();
    for i in 0..100_000u32 {
        ts.absorb_u32(mhash::dom::TWIST, i);
        vs.push(ts.challenge_field(mhash::dom::VS_OUTER));
    }
    let d = t.elapsed().as_secs_f64();
    println!(
        "transcript absorb+challenge: {:.2} Mstep/s [last {:016x}]",
        1e5 / d / 1e6,
        vs.last().unwrap().0
    );
}
