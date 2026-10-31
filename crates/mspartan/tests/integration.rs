//! Black-box integration tests for the public mspartan API, including the
//! mhash::Transcript cross-test (ChallengeSource impl).

use mfield::tower256::F256;
use mfield::K;
use mpoly;
use mspartan::r1cs::SparseMat;
use mspartan::simd::SimdR1cs;
use mspartan::virtual_spartan::{virtual_spartan_prove, virtual_spartan_verify, DualRelations};
use mspartan::{ChallengeSource, R1cs, Segment, SegmentLayout, SimdProof};

/// Private deterministic xorshift challenge source (test-only).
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

fn rand_k(rng: &mut TsXor) -> K {
    let a = rng.next_u64();
    let b = rng.next_u64();
    K((a as u128) | ((b as u128) << 64))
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

/// 4x4 toy system: row 0 booleanity w0*w0 = w0, row 1 (w0+w1)*1 = x0.
fn toy() -> R1cs {
    let a = SparseMat::from_entries(4, 4, vec![(0, 0, K::ONE), (1, 0, K::ONE), (1, 2, K::ONE)]);
    let b = SparseMat::from_entries(4, 4, vec![(0, 0, K::ONE), (1, 1, K::ONE)]);
    let c = SparseMat::from_entries(4, 4, vec![(0, 0, K::ONE), (1, 3, K::ONE)]);
    R1cs::new(a, b, c, 2, 1).unwrap()
}

#[test]
fn public_api_r1cs_roundtrip_and_tamper() {
    let r = toy();
    let w = [K::ONE, K::ZERO];
    let x = [K::ONE];
    assert!(r.sat(&w, &x));
    let mut ts = TsXor::new(1);
    let pf = r.prove(&mut ts, &w, &x).unwrap();
    let mut ts = TsXor::new(1);
    let claim = r.verify(&mut ts, &x, &pf).unwrap();
    assert_eq!(claim.value, pf.v_w);
    // Tamper: every category of round message rejects.
    let mut bad = pf.clone();
    bad.outer[0][1] = bad.outer[0][1] + F256::from_k(K(7));
    let mut ts = TsXor::new(1);
    assert!(r.verify(&mut ts, &x, &bad).is_err());
    let mut bad = pf.clone();
    bad.v[2] = bad.v[2] + F256::from_k(K(7));
    let mut ts = TsXor::new(1);
    assert!(r.verify(&mut ts, &x, &bad).is_err());
    let mut bad = pf.clone();
    bad.inner[1][0] = bad.inner[1][0] + F256::from_k(K(7));
    let mut ts = TsXor::new(1);
    assert!(r.verify(&mut ts, &x, &bad).is_err());
    let mut bad = pf;
    bad.v_w = bad.v_w + F256::from_k(K(7));
    let mut ts = TsXor::new(1);
    assert!(r.verify(&mut ts, &x, &bad).is_err());
}

/// Cross-test: mhash::Transcript drives the reduction as a ChallengeSource.
#[test]
fn mhash_transcript_roundtrip() {
    use mhash::Transcript;
    let r = toy();
    let w = [K::ONE, K::ZERO];
    let x = [K::ONE];
    let mut ts = Transcript::new("mspartan-xtest-r1cs");
    let pf = r.prove(&mut ts, &w, &x).unwrap();
    let mut ts = Transcript::new("mspartan-xtest-r1cs");
    let claim = r.verify(&mut ts, &x, &pf).unwrap();
    assert_eq!(claim.value, pf.v_w);
    // Transcript is deterministic per domain, so a different domain desyncs
    // the challenge stream and the proof must fail.
    let mut ts = Transcript::new("mspartan-xtest-other");
    assert!(r.verify(&mut ts, &x, &pf).is_err());
}

/// Random satisfiable system via the public API: z random bits, z[1] = 1,
/// C hits the constant column so Cz = Az ∘ Bz.
fn random_system(log_m: usize, seed: u64) -> (R1cs, Vec<K>, Vec<K>) {
    let m = 1usize << log_m;
    let mut rng = TsXor::new(seed);
    let mut z: Vec<K> = (0..m)
        .map(|_| K::from_bool(rng.next_u64() & 1 == 1))
        .collect();
    z[1] = K::ONE;
    let mut aent = Vec::new();
    let mut bent = Vec::new();
    for row in 0..m as u32 {
        for _ in 0..2 {
            aent.push((row, (rng.next_u64() % m as u64) as u32, rand_k(&mut rng)));
            bent.push((row, (rng.next_u64() % m as u64) as u32, rand_k(&mut rng)));
        }
    }
    let a = SparseMat::from_entries(m, m, aent);
    let b = SparseMat::from_entries(m, m, bent);
    let az = a.matvec(&z);
    let bz = b.matvec(&z);
    let cent: Vec<(u32, u32, K)> = (0..m).map(|i| (i as u32, 1, az[i] * bz[i])).collect();
    let c = SparseMat::from_entries(m, m, cent);
    let r = R1cs::new(a, b, c, m / 2, m / 2 - 1).unwrap();
    let w: Vec<K> = (0..m / 2).map(|j| z[2 * j]).collect();
    let x: Vec<K> = (1..m / 2).map(|j| z[2 * j + 1]).collect();
    (r, w, x)
}

#[test]
fn simd_public_roundtrip_with_random_structure() {
    let (base, w, x) = random_system(3, 42);
    let simd = SimdR1cs::new(base, 2).unwrap();
    let w_rows: Vec<Vec<K>> = (0..simd.q()).map(|_| w.clone()).collect();
    let x_rows: Vec<Vec<K>> = (0..simd.q()).map(|_| x.clone()).collect();
    assert!(simd.sat(&w_rows, &x_rows));
    let mut ts = TsXor::new(2);
    let pf: SimdProof = simd.prove(&mut ts, &w_rows, &x_rows).unwrap();
    let mut ts = TsXor::new(2);
    let claim = simd.verify(&mut ts, &x_rows, &pf).unwrap();
    assert_eq!(claim.value, pf.v_w);
    let mut bad = pf.clone();
    bad.outer[2][3] = bad.outer[2][3] + F256::from_k(K(9));
    let mut ts = TsXor::new(2);
    assert!(simd.verify(&mut ts, &x_rows, &bad).is_err());
}

#[test]
fn virtual_public_roundtrip() {
    use mspartan::PolyId;
    // Small dual system, w_vars = 64 (m = 128):
    // bin: booleanity rows + xor row; fld: packed product + equality rows.
    let w_vars = 64usize;
    let m = 2 * w_vars;
    let beta = |i: u32| K(1u128 << i);
    let mut ba = Vec::new();
    let mut bb = Vec::new();
    let mut bc = Vec::new();
    for c in 0..w_vars {
        ba.push((c as u32, (2 * c) as u32, K::ONE));
        bb.push((c as u32, (2 * c) as u32, K::ONE));
        bc.push((c as u32, (2 * c) as u32, K::ONE));
    }
    ba.push((w_vars as u32, 0, K::ONE));
    ba.push((w_vars as u32, 2, K::ONE));
    bb.push((w_vars as u32, 1, K::ONE));
    bc.push((w_vars as u32, 4, K::ONE));
    let bin = R1cs::new(
        SparseMat::from_entries(m, m, ba),
        SparseMat::from_entries(m, m, bb),
        SparseMat::from_entries(m, m, bc),
        w_vars,
        w_vars - 1,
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
        w_vars,
        w_vars - 1,
    )
    .unwrap();
    let log_q = 2usize;
    let dual = DualRelations::new(
        SimdR1cs::new(bin, log_q).unwrap(),
        SimdR1cs::new(fld, log_q).unwrap(),
    )
    .unwrap();
    // Satisfying bit witnesses, per instance.
    let q = 1usize << log_q;
    let mut rng = TsXor::new(5);
    let mut w_rows = Vec::new();
    let mut x_rows = Vec::new();
    // Public input uniform across instances (protocol contract).
    let x_pub: Vec<K> = (0..w_vars - 1)
        .map(|_| K::from_bool(rng.next_u64() & 1 == 1))
        .collect();
    for _ in 0..q {
        let mut bits = vec![false; w_vars];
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
        for j in 0..20 {
            bits[20 + j] = pb[j] == 1;
        }
        for j in 0..8 {
            bits[48 + j] = bits[40 + j]; // equality row
        }
        for j in 56..w_vars {
            bits[j] = false; // padding columns
        }
        w_rows.push(bits.iter().map(|&b| K::from_bool(b)).collect());
        x_rows.push(x_pub.clone());
    }
    assert!(dual.sat(&w_rows, &x_rows));
    // Layout over the 64 columns: 16 + 16 + 8 + 8 + 8 + padding 8.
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
    let mut ts = TsXor::new(3);
    let w_bits = mspartan::WitnessBits::from_k_rows(&w_rows, dual.bin.base.w_vars);
    let pf = virtual_spartan_prove(&dual, &layout, &mut ts, &w_bits, &x_rows[0]).unwrap();
    let mut ts = TsXor::new(3);
    let claims = virtual_spartan_verify(&dual, &layout, &mut ts, &x_rows[0], &pf).unwrap();
    assert_eq!(claims.len(), 5);
    // Direct MLE check per segment from the committed-to bit matrix.
    for (i, claim) in claims.iter().enumerate() {
        let seg = &layout.segments[i];
        let mut flat = vec![K::ZERO; q << seg.log_len];
        for u in 0..q {
            for l in 0..(1usize << seg.log_len) {
                flat[u | (l << log_q)] = w_rows[u][layout.column(i, l)];
            }
        }
        assert_eq!(claim.value, mpoly::mle_eval256(&flat, &claim.point));
    }
    // Tamper one segment value.
    let mut bad = pf.clone();
    bad.v_seg[0] = bad.v_seg[0] + F256::from_k(K(11));
    let mut ts = TsXor::new(3);
    assert!(virtual_spartan_verify(&dual, &layout, &mut ts, &x_rows[0], &bad).is_err());
}
