// magnetar guests: canonical workload spec + test harness.
//
// This file is the SINGLE implementation of the expected-output functions
// (docs/WORKLOADS.md / inputs/commission.md table, binding). It is written
// INDEPENDENTLY of the guest sources (host-side styles, u128 math, public
// test vectors as anchors) and is included from test shims of whichever
// interpreter engine is under test:
//   - guests/tools/normalize/tests/interp_workloads.rs  (reference interp)
//   - crates/mvm/tests/workloads.rs                     (mvm, after merge)
// via `#[path]`. Therefore: std-only, no crate deps, no #[test] inside.

use std::fmt::Write as _;

pub const WORKLOADS: &[&str] = &[
    "fibonacci",
    "hot-cell-increment",
    "stream-copy",
    "pointer-chase",
    "binary-search",
    "radix-sort-u64",
    "lz4-decode",
    "varint-decode",
    "sha256",
    "keccak-f1600",
    "sha256-merkle-path",
    "erc20-transfer",
    "erc20-transfer-from",
    "erc20-mixed-block",
    "evm-erc20-transfer",
];

/// Execution engine under test: run an ELF on a seed under the guest ABI.
pub trait Engine {
    fn name(&self) -> &'static str;
    fn run(&self, elf: &[u8], seed: &[u8; 32], max_cycles: u64) -> Result<Vec<u8>, String>;
}

/// 4 fixed seeds + 1 all-zero seed.
pub fn test_seeds() -> Vec<(&'static str, [u8; 32])> {
    let mut seq = [0u8; 32];
    for (i, b) in seq.iter_mut().enumerate() {
        *b = i as u8;
    }
    vec![
        ("seq", seq),
        ("ascii", *b"magnetar-guest-workload-seed#012"),
        ("alt", [0x55u8; 32]),
        ("ff", [0xff; 32]),
        ("zero", [0u8; 32]),
    ]
}

/// Locate guests/bin relative to the test cwd (works from any crate dir).
pub fn guests_bin() -> std::path::PathBuf {
    for cand in [
        "guests/bin",
        "../../guests/bin",
        "../../../guests/bin",
        "../../../../guests/bin",
    ] {
        let p = std::path::PathBuf::from(cand);
        if p.join("fibonacci.elf").exists() {
            return p;
        }
    }
    panic!(
        "cannot locate guests/bin from cwd {:?}",
        std::env::current_dir()
    );
}

pub fn elf_path(name: &str) -> std::path::PathBuf {
    guests_bin().join(format!("{name}.elf"))
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn le64(v: u64) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

fn le256(limbs: &[u64; 4]) -> Vec<u8> {
    let mut v = Vec::with_capacity(32);
    for l in limbs {
        v.extend_from_slice(&l.to_le_bytes());
    }
    v
}

fn words(seed: &[u8; 32]) -> [u64; 4] {
    let mut w = [0u64; 4];
    for i in 0..4 {
        w[i] = u64::from_le_bytes(seed[8 * i..8 * i + 8].try_into().unwrap());
    }
    w
}

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4), anchored to public vectors by sha256_selfcheck().
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_compress(h: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes(block[4 * i..4 * i + 4].try_into().unwrap());
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
        (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bitlen = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks(64) {
        sha256_compress(&mut h, chunk);
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

/// Anchor the spec's SHA-256 against public FIPS vectors.
pub fn sha256_selfcheck() {
    assert_eq!(
        hex(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex(&sha256(&[0x61u8; 64])),
        "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
    );
}

// ---------------------------------------------------------------------------
// Keccak-f[1600] (FIPS 202), anchored via SHA3-256 vectors.
// ---------------------------------------------------------------------------

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

// rotation offsets r[x][y], lane index = x + 5*y
const KECCAK_R: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],   // x=0, y=0..4
    [1, 44, 10, 45, 2],   // x=1
    [62, 6, 43, 15, 61],  // x=2
    [28, 55, 25, 21, 56], // x=3
    [27, 20, 39, 8, 14],  // x=4
];

pub fn keccak_f1600(a: &mut [u64; 25]) {
    for round in 0..24 {
        // theta
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] ^= d[x];
            }
        }
        // rho + pi into b
        let mut b = [0u64; 25];
        for y in 0..5 {
            for x in 0..5 {
                let idx = x + 5 * y;
                let nidx = y + 5 * ((2 * x + 3 * y) % 5);
                b[nidx] = a[idx].rotate_left(KECCAK_R[x][y]);
            }
        }
        // chi
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        // iota
        a[0] ^= KECCAK_RC[round];
    }
}

pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut a = [0u64; 25];
    let mut buf = data.to_vec();
    buf.push(0x06);
    while buf.len() % 136 != 0 {
        buf.push(0);
    }
    let n = buf.len() / 136;
    let last = &mut buf[136 * n - 136..][..136];
    last[135] |= 0x80;
    for block in buf.chunks(136) {
        for i in 0..17 {
            a[i] ^= u64::from_le_bytes(block[8 * i..8 * i + 8].try_into().unwrap());
        }
        keccak_f1600(&mut a);
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[8 * i..8 * i + 8].copy_from_slice(&a[i].to_le_bytes());
    }
    out
}

/// Anchor the spec's Keccak via public SHA3-256 vectors.
pub fn keccak_selfcheck() {
    assert_eq!(
        hex(&sha3_256(b"")),
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    );
    assert_eq!(
        hex(&sha3_256(b"abc")),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
    assert_eq!(
        hex(&sha3_256(&[0x61u8; 64])),
        "043d104b5480439c7acff8831ee195183928d9b7f8fcb0c655a086a87923ffee"
    );
}

// ---------------------------------------------------------------------------
// 256-bit values as four little-endian u64 limbs (host: u128 carries).
// ---------------------------------------------------------------------------

type U256 = [u64; 4];

fn add256(x: &U256, y: &U256) -> (U256, u64) {
    let mut r = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let s = x[i] as u128 + y[i] as u128 + carry;
        r[i] = s as u64;
        carry = s >> 64;
    }
    (r, carry as u64)
}

fn sub256(x: &U256, y: &U256) -> U256 {
    let mut r = [0u64; 4];
    let mut borrow = 0i128;
    for i in 0..4 {
        let d = x[i] as i128 - y[i] as i128 - borrow;
        if d < 0 {
            r[i] = (d + (1i128 << 64)) as u64;
            borrow = 1;
        } else {
            r[i] = d as u64;
            borrow = 0;
        }
    }
    r
}

fn ge256(x: &U256, y: &U256) -> bool {
    for i in (0..4).rev() {
        if x[i] != y[i] {
            return x[i] > y[i];
        }
    }
    true
}

/// Token state: from/to/amount/allowance are the LE256 integers of the seed
/// rotated left by 0/8/16/24 bytes (= limb rotations by 0/1/2/3).
fn token_state(w: &[u64; 4]) -> (U256, U256, U256, U256) {
    let from = *w;
    let to = [w[1], w[2], w[3], w[0]];
    let amount = [w[2], w[3], w[0], w[1]];
    let allowance = [w[3], w[0], w[1], w[2]];
    (from, to, amount, allowance)
}

fn le_u256_of_byte(v: u8) -> U256 {
    [v as u64, 0, 0, 0]
}

// ---------------------------------------------------------------------------
// The binding expected-output table.
// ---------------------------------------------------------------------------

pub fn expected_output(name: &str, seed: &[u8; 32]) -> Vec<u8> {
    let w = words(seed);
    let [a, b, c, d] = w;
    match name {
        "fibonacci" => {
            let n = 16 + (a & 31);
            let (mut x, mut y) = (b, c);
            for _ in 0..n {
                let t = x.wrapping_add(y);
                x = y;
                y = t;
            }
            le64(x)
        }
        "hot-cell-increment" => le64(b.wrapping_add(16 + (a & 31))),
        "stream-copy" => {
            let mut out = Vec::new();
            for v in w {
                out.extend_from_slice(&le64(v));
            }
            out
        }
        "pointer-chase" => {
            let table = [a & 3, b & 3, c & 3, d & 3];
            let mut idx = (d >> 2) & 3;
            for _ in 0..16 + ((d >> 4) & 31) {
                idx = table[idx as usize];
            }
            le64(idx)
        }
        "binary-search" => {
            let mut arr = [a, b, c];
            arr.sort_unstable();
            let idx = arr.iter().filter(|&&v| v < d).count() as u64;
            le64(idx)
        }
        "radix-sort-u64" => {
            let mut arr = w;
            arr.sort_unstable();
            let mut out = Vec::new();
            for v in arr {
                out.extend_from_slice(&le64(v));
            }
            out
        }
        "lz4-decode" => {
            // Block 88 || seed[0:8] || 08 00 c0 || seed[8:20] per the binding
            // description: eight literals, an offset-eight overlapping match
            // of length twelve, twelve final literals (32 bytes total).
            let mut out: Vec<u8> = seed[0..8].to_vec();
            for _ in 0..12 {
                let n = out.len();
                let byte = out[n - 8];
                out.push(byte);
            }
            out.extend_from_slice(&seed[8..20]);
            debug_assert_eq!(out.len(), 32);
            out
        }
        "varint-decode" => {
            // canonical LEB128 round-trip of each masked word
            let mut buf = Vec::new();
            for v in w {
                let mut v = v & ((1u64 << 56) - 1);
                loop {
                    let mut byte = (v & 0x7f) as u8;
                    v >>= 7;
                    if v != 0 {
                        byte |= 0x80;
                    }
                    buf.push(byte);
                    if v == 0 {
                        break;
                    }
                }
            }
            let mut vals = Vec::new();
            let mut i = 0usize;
            for _ in 0..4 {
                let mut v: u64 = 0;
                let mut shift = 0u32;
                while i < buf.len() {
                    let byte = buf[i];
                    i += 1;
                    v |= ((byte & 0x7f) as u64) << shift;
                    shift += 7;
                    if byte & 0x80 == 0 {
                        break;
                    }
                }
                vals.push(v);
            }
            let mut out = Vec::new();
            for v in vals {
                out.extend_from_slice(&le64(v));
            }
            out
        }
        "sha256" => sha256(seed).to_vec(),
        "keccak-f1600" => {
            let mut lanes = [0u64; 25];
            lanes[0] = a;
            lanes[1] = b;
            lanes[2] = c;
            lanes[3] = d;
            keccak_f1600(&mut lanes);
            let mut out = Vec::new();
            for l in lanes {
                out.extend_from_slice(&le64(l));
            }
            out
        }
        "sha256-merkle-path" => {
            let mut h = sha256(seed);
            for i in 0..2u8 {
                let mut m = seed.to_vec();
                m.push(i);
                let s = sha256(&m);
                let (l, r) = if (a >> i) & 1 == 1 { (s, h) } else { (h, s) };
                let mut m = l.to_vec();
                m.extend_from_slice(&r);
                h = sha256(&m);
            }
            h.to_vec()
        }
        "erc20-transfer" => {
            let (from, to, amount, _) = token_state(&w);
            let ok = ge256(&from, &amount) && add256(&to, &amount).1 == 0;
            let (from, to) = if ok {
                (sub256(&from, &amount), add256(&to, &amount).0)
            } else {
                (from, to)
            };
            let mut out = le64(ok as u64);
            out.extend_from_slice(&le256(&from));
            out.extend_from_slice(&le256(&to));
            out
        }
        "erc20-transfer-from" => {
            let (from, to, amount, allowance) = token_state(&w);
            let ok =
                ge256(&from, &amount) && add256(&to, &amount).1 == 0 && ge256(&allowance, &amount);
            let (from, to, allowance) = if ok {
                (
                    sub256(&from, &amount),
                    add256(&to, &amount).0,
                    sub256(&allowance, &amount),
                )
            } else {
                (from, to, allowance)
            };
            let mut out = le64(ok as u64);
            out.extend_from_slice(&le256(&from));
            out.extend_from_slice(&le256(&to));
            out.extend_from_slice(&le256(&allowance));
            out
        }
        "erc20-mixed-block" => {
            let (from, to, amount, allowance) = token_state(&w);
            let mut bal = [from, to, amount, allowance];
            let mut mask = 0u64;
            for i in 0..8usize {
                let amt = le_u256_of_byte(seed[i]);
                let f = i & 3;
                let t = (i + 1) & 3;
                if ge256(&bal[f], &amt) && add256(&bal[t], &amt).1 == 0 {
                    bal[f] = sub256(&bal[f], &amt);
                    bal[t] = add256(&bal[t], &amt).0;
                    mask |= 1 << i;
                }
            }
            let mut out = le64(mask);
            for v in bal {
                out.extend_from_slice(&le256(&v));
            }
            out
        }
        "evm-erc20-transfer" => {
            // Commission semantics for the fixed bytecode
            //   60403560003554818110601d5781900360003555602035540160203555005b60006000fd
            // with calldata BE256(0)||BE256(1)||BE256(amount) and storage
            // {0: from, 1: to}: revert (success=0, storage restored) when the
            // sender balance is below the amount; otherwise slot0 -= amount,
            // slot1 += amount with EVM's modulo-2^256 arithmetic.
            let (from, to, amount, _) = token_state(&w);
            if ge256(&from, &amount) {
                let slot0 = sub256(&from, &amount);
                let slot1 = add256(&to, &amount).0; // wraps per EVM
                let mut out = le64(1);
                out.extend_from_slice(&le256(&slot0));
                out.extend_from_slice(&le256(&slot1));
                out
            } else {
                let mut out = le64(0);
                out.extend_from_slice(&le256(&from));
                out.extend_from_slice(&le256(&to));
                out
            }
        }
        _ => panic!("unknown workload {name}"),
    }
}

pub fn hex(b: &[u8]) -> String {
    let mut s = String::new();
    for byte in b {
        let _ = write!(s, "{byte:02x}");
    }
    s
}

/// Run every workload x every seed through `engine` and assert exact bytes.
pub fn run_all(engine: &dyn Engine, max_cycles: u64) {
    sha256_selfcheck();
    keccak_selfcheck();
    for name in WORKLOADS {
        let path = elf_path(name);
        let elf = std::fs::read(&path)
            .unwrap_or_else(|e| panic!("{}: cannot read {}: {e}", engine.name(), path.display()));
        for (seed_name, seed) in test_seeds() {
            let exp = expected_output(name, &seed);
            let got = engine.run(&elf, &seed, max_cycles).unwrap_or_else(|e| {
                panic!("{} {name} [{seed_name}]: run failed: {e}", engine.name())
            });
            assert_eq!(
                hex(&got),
                hex(&exp),
                "{}: workload {name} seed {seed_name}: output mismatch\n  seed = {}",
                engine.name(),
                hex(&seed)
            );
        }
    }
}
