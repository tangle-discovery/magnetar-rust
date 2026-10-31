//! Stub-commitment end-to-end (deliverable 5e): commit a random bit-witness
//! via sha256-of-packed-bits (128 bits per K, canonical bytes), run Virtual
//! Spartan, and verify each per-segment claim against DIRECT evaluation of
//! the committed tables.

use mfield::tower256::F256;
use mfield::K;
use mhash::sha256;
use mspartan::r1cs::SparseMat;
use mspartan::simd::SimdR1cs;
use mspartan::virtual_spartan::{virtual_spartan_prove, virtual_spartan_verify, DualRelations};
use mspartan::{ChallengeSource, PolyId, R1cs, Segment, SegmentLayout};

struct TsXor {
    s: u64,
    ctr: u32,
}

impl TsXor {
    fn new(seed: u64) -> Self {
        let mut z = seed.wrapping_add(0x9E3779B97F4A7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z = z ^ (z >> 31);
        Self { s: z | 1, ctr: 0 }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.s;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.s = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
}

impl ChallengeSource for TsXor {
    fn absorb_bytes(&mut self, dom: u32, bytes: &[u8]) {
        // Fixed-challenge algebra oracle, deliberately not a Fiat-Shamir source.
        let _ = (dom, bytes);
    }

    fn challenge_field(&mut self, dom: u32) -> K {
        self.ctr = self.ctr.wrapping_add(1);
        let a = self.next_u64() ^ (dom as u64).rotate_left(32) ^ ((self.ctr as u64) << 1);
        let b = self.next_u64().rotate_left(17);
        K((a as u128) | ((b as u128) << 64))
    }

    fn challenge_field256(&mut self, dom: u32) -> F256 {
        self.ctr = self.ctr.wrapping_add(1);
        let a = self.next_u64() ^ (dom as u64).rotate_left(32) ^ ((self.ctr as u64) << 1);
        let b = self.next_u64().rotate_left(17);
        let c = self.next_u64() ^ (dom as u64).rotate_left(16);
        let d = self.next_u64().rotate_left(23);
        F256 {
            lo: K((a as u128) | ((b as u128) << 64)),
            hi: K((c as u128) | ((d as u128) << 64)),
        }
    }
}

const W_VARS: usize = 64;
const LOG_Q: usize = 2;

/// Pack the bit-witness 128 bits per K (bit i = coordinate beta_i) and hash
/// the canonical bytes: the stub commitment.
fn commit_bits(bits: &[bool]) -> ([u8; 32], Vec<K>) {
    assert!(bits.len() % 128 == 0);
    let packed: Vec<K> = bits
        .chunks(128)
        .map(|c| {
            let mut b = [0u8; 128];
            for (i, &bit) in c.iter().enumerate() {
                b[i] = bit as u8;
            }
            K::from_bits(&b)
        })
        .collect();
    let mut bytes = Vec::new();
    for p in &packed {
        bytes.extend_from_slice(&p.canonical_bytes());
    }
    (sha256(&bytes), packed)
}

/// Unpack (inverse of the commitment packing) to rebuild the committed table.
fn unpack(packed: &[K]) -> Vec<bool> {
    let mut bits = Vec::with_capacity(packed.len() * 128);
    for p in packed {
        for b in p.to_bits() {
            bits.push(b == 1);
        }
    }
    bits
}

fn beta(i: u32) -> K {
    K(1u128 << i)
}

fn build_dual() -> DualRelations {
    let m = 2 * W_VARS;
    // bin: booleanity rows for all 64 witness columns + one xor row.
    let mut ba = Vec::new();
    let mut bb = Vec::new();
    let mut bc = Vec::new();
    for c in 0..W_VARS {
        ba.push((c as u32, (2 * c) as u32, K::ONE));
        bb.push((c as u32, (2 * c) as u32, K::ONE));
        bc.push((c as u32, (2 * c) as u32, K::ONE));
    }
    ba.push((W_VARS as u32, 0, K::ONE));
    ba.push((W_VARS as u32, 2, K::ONE));
    bb.push((W_VARS as u32, 1, K::ONE));
    bc.push((W_VARS as u32, 4, K::ONE));
    let bin = R1cs::new(
        SparseMat::from_entries(m, m, ba),
        SparseMat::from_entries(m, m, bb),
        SparseMat::from_entries(m, m, bc),
        W_VARS,
        W_VARS - 1,
    )
    .unwrap();
    // fld: packed 10-bit product row (a*b = c over K) + packed equality row.
    let mut fa = Vec::new();
    let mut fb = Vec::new();
    let mut fc = Vec::new();
    for i in 0..10u32 {
        fa.push((0, 2 * i, beta(i)));
        fb.push((0, 2 * (10 + i), beta(i)));
    }
    for j in 0..20u32 {
        fc.push((0, 2 * (20 + j), beta(j)));
    }
    for i in 0..8u32 {
        fa.push((1, 2 * (40 + i), beta(i)));
        fc.push((1, 2 * (48 + i), beta(i)));
    }
    fb.push((1, 1, K::ONE));
    let fld = R1cs::new(
        SparseMat::from_entries(m, m, fa),
        SparseMat::from_entries(m, m, fb),
        SparseMat::from_entries(m, m, fc),
        W_VARS,
        W_VARS - 1,
    )
    .unwrap();
    DualRelations::new(
        SimdR1cs::new(bin, LOG_Q).unwrap(),
        SimdR1cs::new(fld, LOG_Q).unwrap(),
    )
    .unwrap()
}

/// Random satisfying bit-witness rows (q x 64), row-major flat bits.
fn random_sat_witness(seed: u64) -> (Vec<Vec<bool>>, Vec<Vec<K>>) {
    let q = 1usize << LOG_Q;
    let mut rng = TsXor::new(seed);
    // Public input is uniform across instances (protocol contract).
    let x: Vec<K> = (0..W_VARS - 1)
        .map(|_| K::from_bool(rng.next_u64() & 1 == 1))
        .collect();
    let mut rows = Vec::new();
    let mut x_rows = Vec::new();
    for _ in 0..q {
        let mut bits = vec![false; W_VARS];
        for b in bits.iter_mut() {
            *b = rng.next_u64() & 1 == 1;
        }
        bits[2] = bits[0] ^ bits[1]; // xor row
        let pack = |sl: &[bool]| -> K {
            let mut v = 0u128;
            for (i, &b) in sl.iter().enumerate() {
                if b {
                    v |= 1u128 << i;
                }
            }
            K(v)
        };
        let a = pack(&bits[0..10]);
        let b = pack(&bits[10..20]);
        let pb = (a * b).to_bits();
        for (j, coord) in pb.iter().enumerate().take(20) {
            bits[20 + j] = *coord == 1;
        }
        for j in 0..8 {
            bits[48 + j] = bits[40 + j]; // equality row
        }
        for j in 56..W_VARS {
            bits[j] = false; // padding columns
        }
        rows.push(bits);
        x_rows.push(x.clone());
    }
    (rows, x_rows)
}

#[test]
fn stub_commitment_end_to_end() {
    let dual = build_dual();
    let (bit_rows, x_rows) = random_sat_witness(0xC0FFEE);
    let w_rows: Vec<Vec<K>> = bit_rows
        .iter()
        .map(|r| r.iter().map(|&b| K::from_bool(b)).collect())
        .collect();
    assert!(dual.sat(&w_rows, &x_rows));
    // Commit: flatten row-major, pack, hash.
    let mut flat_bits = Vec::new();
    for row in &bit_rows {
        flat_bits.extend_from_slice(row);
    }
    let (cm, packed) = commit_bits(&flat_bits);
    // The commitment binds the witness: any flipped bit changes the hash.
    let mut flipped = flat_bits.clone();
    flipped[17] = !flipped[17];
    let (cm2, _) = commit_bits(&flipped);
    assert_ne!(cm, cm2);
    // Layout: 16 + 16 + 8 + 8 + 8 + padding 8 = 64 columns.
    let layout = SegmentLayout::new(vec![
        Segment {
            id: PolyId::Segment(0),
            log_len: 4,
            suffix: 0,
            padding: false,
        },
        Segment {
            id: PolyId::Segment(1),
            log_len: 4,
            suffix: 1,
            padding: false,
        },
        Segment {
            id: PolyId::Segment(2),
            log_len: 3,
            suffix: 4,
            padding: false,
        },
        Segment {
            id: PolyId::Segment(3),
            log_len: 3,
            suffix: 5,
            padding: false,
        },
        Segment {
            id: PolyId::Segment(4),
            log_len: 3,
            suffix: 6,
            padding: false,
        },
        Segment {
            id: PolyId::Segment(5),
            log_len: 3,
            suffix: 7,
            padding: true,
        },
    ])
    .unwrap();
    // Virtual Spartan against the committed witness.
    let mut ts = TsXor::new(7);
    let w_bits = mspartan::WitnessBits::from_k_rows(&w_rows, dual.bin.base.w_vars);
    let pf = virtual_spartan_prove(&dual, &layout, &mut ts, &w_bits, &x_rows[0]).unwrap();
    let mut ts = TsXor::new(7);
    let claims = virtual_spartan_verify(&dual, &layout, &mut ts, &x_rows[0], &pf).unwrap();
    assert_eq!(claims.len(), 5);
    // Verify every per-segment claim against DIRECT MLE evaluation of the
    // committed tables (unpacked from the packed commitment).
    let committed_bits = unpack(&packed);
    let q = 1usize << LOG_Q;
    assert_eq!(committed_bits.len(), q * W_VARS);
    for (i, claim) in claims.iter().enumerate() {
        let seg = &layout.segments[i];
        let mut table = vec![K::ZERO; q << seg.log_len];
        for u in 0..q {
            for l in 0..(1usize << seg.log_len) {
                let col = layout.column(i, l);
                table[u | (l << LOG_Q)] = K::from_bool(committed_bits[u * W_VARS + col]);
            }
        }
        assert_eq!(
            claim.value,
            mpoly::mle_eval256(&table, &claim.point),
            "segment {i} claim mismatch against committed table"
        );
        assert_eq!(claim.poly, PolyId::Segment(i as u32));
        assert_eq!(claim.point.len(), LOG_Q + seg.log_len);
    }
}
