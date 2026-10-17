//! F256-path digest pin (twin of k_digest_pin.rs): the canonical
//! serialization digest of an F256 Virtual Spartan proof over a fixed
//! `mhash::Transcript` genesis is pinned, guarding the twin's proof bytes
//! (draw order, absorb framing, round-polynomial coefficients) against
//! accidental drift.

use mfield::K;
use mfield::tower256::F256;
use mhash::sha256;
use mhash::Transcript;
use mspartan::r1cs::SparseMat;
use mspartan::simd::SimdR1cs;
use mspartan::virtual256::{virtual_spartan_prove_256, virtual_spartan_verify_256, VirtualProof256};
use mspartan::virtual_spartan::DualRelations;
use mspartan::{PolyId, R1cs, Segment, SegmentLayout};

struct XorRng {
    s: u64,
}

impl XorRng {
    fn new(seed: u64) -> Self {
        let mut z = seed.wrapping_add(0x9E3779B97F4A7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z = z ^ (z >> 31);
        Self { s: z | 1 }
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

const W_VARS: usize = 64;
const LOG_Q: usize = 2;
const TS_DOMAIN: &str = "mspartan/f256-digest-pin";

fn beta(i: u32) -> K {
    K(1u128 << i)
}

fn build_dual() -> DualRelations {
    let m = 2 * W_VARS;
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

fn random_sat_witness(seed: u64) -> (Vec<Vec<K>>, Vec<Vec<K>>) {
    let q = 1usize << LOG_Q;
    let mut rng = XorRng::new(seed);
    let mut w_rows = Vec::new();
    let mut x_rows = Vec::new();
    for _ in 0..q {
        let mut bits = vec![false; W_VARS];
        for b in bits.iter_mut() {
            *b = rng.next_u64() & 1 == 1;
        }
        bits[2] = bits[0] ^ bits[1];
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
            bits[48 + j] = bits[40 + j];
        }
        for j in 56..W_VARS {
            bits[j] = false;
        }
        w_rows.push(bits.iter().map(|&b| K::from_bool(b)).collect());
        x_rows.push(
            (0..W_VARS - 1)
                .map(|_| K::from_bool(rng.next_u64() & 1 == 1))
                .collect(),
        );
    }
    (w_rows, x_rows)
}

/// Canonical serialization of an F256-path proof: length-prefixed sections
/// (u32 LE), every field element contributing its 32 canonical LE bytes
/// (lo||hi), in declaration order.
fn serialize_proof256(pf: &VirtualProof256) -> Vec<u8> {
    let mut out = Vec::new();
    let mut push_fields = |vals: &[F256], out: &mut Vec<u8>| {
        out.extend_from_slice(&(vals.len() as u32).to_le_bytes());
        for v in vals {
            out.extend_from_slice(&v.canonical_bytes());
        }
    };
    for t in 0..2 {
        out.extend_from_slice(&(pf.outer[t].len() as u32).to_le_bytes());
        for round in &pf.outer[t] {
            push_fields(round, &mut out);
        }
    }
    push_fields(&pf.v[0], &mut out);
    push_fields(&pf.v[1], &mut out);
    out.extend_from_slice(&(pf.inner.len() as u32).to_le_bytes());
    for round in &pf.inner {
        push_fields(round, &mut out);
    }
    out.extend_from_slice(&pf.v_w.canonical_bytes());
    push_fields(&pf.v_seg, &mut out);
    out
}

#[test]
fn f256_path_proof_digest_is_pinned() {
    let dual = build_dual();
    let (w_rows, x_rows) = random_sat_witness(0xF00D_F00D);
    assert!(dual.sat(&w_rows, &x_rows));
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
    let mut ts = Transcript::new(TS_DOMAIN);
    let pf = virtual_spartan_prove_256(&dual, &layout, &mut ts, &w_rows, &x_rows).unwrap();
    let mut ts2 = Transcript::new(TS_DOMAIN);
    let claims = virtual_spartan_verify_256(&dual, &layout, &mut ts2, &x_rows, &pf).unwrap();
    assert_eq!(claims.len(), 5);
    // Determinism: a fresh run serializes identically.
    let mut ts3 = Transcript::new(TS_DOMAIN);
    let pf3 = virtual_spartan_prove_256(&dual, &layout, &mut ts3, &w_rows, &x_rows).unwrap();
    assert_eq!(serialize_proof256(&pf), serialize_proof256(&pf3));
    let digest = sha256(&serialize_proof256(&pf));
    // Pinned over the canonical F256 serialization (see serialize_proof256).
    const PINNED: [u8; 32] = [
        0x74, 0xa3, 0xe4, 0x5d, 0x6c, 0xb5, 0xf3, 0x78, 0x0c, 0xa9, 0xfc, 0xe2, 0x60, 0x95,
        0x62, 0x51, 0x4e, 0xa9, 0x77, 0x41, 0xc3, 0x3a, 0x4f, 0xfc, 0x03, 0x2d, 0xcf, 0x90,
        0x41, 0x87, 0x69, 0x99,
    ];
    assert_eq!(digest, PINNED);
}
