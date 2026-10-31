//! Native memory-stage checks against directly evaluated source bits.
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mprove::memwire_stages256::*;
fn word_eval(words: &[u64], col: &[F256], row: &[F256]) -> F256 {
    let cw = mpoly::eq_table256(col);
    let rw = mpoly::eq_table256(row);
    words.iter().zip(rw).fold(F256::ZERO, |a, (&w, r)| {
        let v = (0..64)
            .filter(|&b| (w >> b) & 1 == 1)
            .fold(F256::ZERO, |v, b| v + cw[b]);
        a + r * v
    })
}
fn col_eval(bits: &[u8], row: &[F256]) -> F256 {
    let vals = bits.iter().map(|&b| K(b as u128)).collect::<Vec<_>>();
    mpoly::mle_eval256(&vals, row)
}
fn codecs<T>(bytes: Vec<u8>, decode: impl Fn(&[u8]) -> Result<T, String>) {
    assert!(decode(&bytes).is_ok());
    for i in [0, 3, 4, bytes.len() / 2, bytes.len() - 1] {
        assert!(decode(&bytes[..i]).is_err());
    }
    let mut trail = bytes.clone();
    trail.push(0);
    assert!(decode(&trail).is_err());
    let mut ver = bytes;
    ver[0] = 1;
    assert!(decode(&ver).is_err());
}
#[test]
fn final_state_high_limb_column_binding_and_codec() {
    let (n, nw, retired) = (3, 33, 5u32);
    let mut bits = vec![vec![0u8; nw]; 1 << n];
    for j in 0..(1 << n) - 1 {
        for k in 0..nw {
            bits[j][k] = ((j * 19 + k * 7) & 1) as u8;
        }
    }
    let want = 1u128 | ((retired as u128) << 1);
    for k in 0..nw {
        bits[(1 << n) - 1][k] =
            ((want >> k) & 1) as u8 ^ bits[..(1 << n) - 1].iter().fold(0, |v, r| v ^ r[k]);
    }
    let mut tp = Transcript::new("state-field-lift");
    let out = state_stage_prove(&mut tp, &bits, retired);
    assert!(out.rho.iter().all(|r| r.hi != K::ZERO));
    let enc = state_stage_to_bytes(&out.proof);
    let p = state_stage_from_bytes(&enc).unwrap();
    assert_eq!(state_stage_to_bytes(&p), enc);
    let mut tv = Transcript::new("state-field-lift");
    let (rho, cols) = state_stage_verify(&mut tv, retired, nw, n, &p).unwrap();
    assert_eq!(tp.challenge_field256(77), tv.challenge_field256(77));
    for (k, value) in cols {
        assert_eq!(
            value,
            col_eval(
                &bits.iter().map(|r| r[k as usize]).collect::<Vec<_>>(),
                &rho
            )
        );
    }
    let mut bad = p.clone();
    bad.rounds[0][0].hi = bad.rounds[0][0].hi + K::ONE;
    assert!(state_stage_verify(
        &mut Transcript::new("state-field-lift"),
        retired,
        nw,
        n,
        &bad
    )
    .is_err());
    codecs(enc, state_stage_from_bytes);
}
#[test]
fn shift_high_limb_claims_match_source_and_public_routes() {
    let n = 3;
    let src = (0..8)
        .map(|j| 0xfedc_ba98_7654_3210u64.rotate_left(j * 7))
        .collect::<Vec<_>>();
    let routes = [
        (1, 0),
        (1, 63),
        (2, 17),
        (3, 37),
        (4, 0),
        (4, 31),
        (2, 63),
        (0, 0),
    ];
    let mut lanes = Vec::new();
    let mut dst = Vec::new();
    for (j, &(kind, m)) in routes.iter().enumerate() {
        if kind == 0 {
            lanes.push((0, 0));
            dst.push(0);
            continue;
        }
        let (lo, hi) = lanes_pub(kind, m);
        lanes.push((1u16 << lo, 1u16 << hi));
        dst.push(match kind {
            1 => src[j] << m,
            2 => src[j] >> m,
            3 => ((src[j] as i64) >> m) as u64,
            _ => (((src[j] as u32) >> m) as i32 as i64) as u64,
        });
    }
    let mut tp = Transcript::new("shift-field-lift");
    let out = shift_stage_prove(&mut tp, &src, &dst, &lanes, n);
    assert!(out
        .r_o
        .iter()
        .chain(&out.r_j)
        .chain(&out.proof.sc.rho)
        .all(|x| x.hi != K::ZERO));
    let enc = shift_stage_to_bytes(&out.proof);
    let p = shift_stage_from_bytes(&enc).unwrap();
    assert_eq!(enc, shift_stage_to_bytes(&p));
    let mut tv = Transcript::new("shift-field-lift");
    let c = shift_stage_verify(&mut tv, n, &p).unwrap();
    assert_eq!(tp.challenge_field256(77), tv.challenge_field256(77));
    assert_eq!(c.y_claim, word_eval(&dst, &c.r_o, &c.r_j));
    assert_eq!(c.rs1v_claim, word_eval(&src, &c.rho[8..14], &c.rho[21..]));
    for i in 0..16 {
        assert_eq!(
            c.hlo_lanes[i],
            col_eval(
                &lanes
                    .iter()
                    .map(|l| ((l.0 >> i) & 1) as u8)
                    .collect::<Vec<_>>(),
                &c.rho[21..]
            )
        );
        assert_eq!(
            c.hhi_lanes[i],
            col_eval(
                &lanes
                    .iter()
                    .map(|l| ((l.1 >> i) & 1) as u8)
                    .collect::<Vec<_>>(),
                &c.rho[21..]
            )
        );
    }
    let mut bad = p.clone();
    bad.sc.sc.rounds[0].0[0].hi = bad.sc.sc.rounds[0].0[0].hi + K::ONE;
    assert!(shift_stage_verify(&mut Transcript::new("shift-field-lift"), n, &bad).is_err());
    codecs(enc, shift_stage_from_bytes);
}
#[test]
fn store_high_limb_weights_claims_and_canonical_decode() {
    let n = 3;
    let old = (0..8)
        .map(|j| 0x8765_4321_fedc_ba98u64.rotate_left(j * 3))
        .collect::<Vec<_>>();
    let src = (0..8)
        .map(|j| 0x1234_5678_9abc_def0u64.rotate_left(j * 5))
        .collect::<Vec<_>>();
    let width = vec![0, 1, 2, 3, 0, 1, 2, 3];
    let offsets = vec![7, 6, 4, 0, 3, 2, 0, 0];
    let store = vec![true, true, true, true, false, true, false, false];
    let low = offsets
        .iter()
        .map(|&o| [(o & 1) as u8, ((o >> 1) & 1) as u8, ((o >> 2) & 1) as u8])
        .collect::<Vec<_>>();
    let inc = (0..8)
        .map(|j| {
            if !store[j] {
                return 0;
            }
            let bits = 8 * WIDTH_BYTES[width[j]];
            let mask = if bits == 64 {
                u64::MAX
            } else {
                ((1u64 << bits) - 1) << (8 * offsets[j])
            };
            (old[j] ^ (src[j] << (8 * offsets[j]))) & mask
        })
        .collect::<Vec<_>>();
    let mut point = Transcript::new("store-parent-points");
    let fq = (0..6)
        .map(|_| point.challenge_field256(dom::TWIST))
        .collect::<Vec<_>>();
    let fj = (0..n)
        .map(|_| point.challenge_field256(dom::TWIST))
        .collect::<Vec<_>>();
    let claim = word_eval(&inc, &fq, &fj);
    assert_ne!(claim.hi, K::ZERO);
    let wit = StoreWit {
        old: &old,
        src: &src,
        width: &width,
        low3: &low,
        store: &store,
    };
    let mut tp = Transcript::new("store-field-lift");
    let out = store_stage_prove(&mut tp, &wit, &fq, &fj, claim, n);
    let enc = store_stage_to_bytes(&out.proof);
    let p = store_stage_from_bytes(&enc).unwrap();
    assert_eq!(enc, store_stage_to_bytes(&p));
    // Established decoder regression: degree-eight cycle rounds need nine
    // coefficients. A tenth coefficient exceeds both codec and verifier caps.
    assert_eq!(p.sc.sc.rounds.len(), 12 + n);
    assert!(p.sc.sc.rounds[..12].iter().all(|r| r.0.len() == 3));
    assert!(p.sc.sc.rounds[12..].iter().all(|r| r.0.len() == 9));
    let mut over_degree = p.clone();
    over_degree.sc.sc.rounds[12].0.push(F256::ZERO);
    assert!(store_stage_from_bytes(&store_stage_to_bytes(&over_degree)).is_err());
    assert!(store_stage_verify(
        &mut Transcript::new("store-field-lift"),
        &fq,
        &fj,
        claim,
        n,
        &over_degree
    )
    .is_err());
    let mut tv = Transcript::new("store-field-lift");
    let c = store_stage_verify(&mut tv, &fq, &fj, claim, n, &p).unwrap();
    assert_eq!(tp.challenge_field256(77), tv.challenge_field256(77));
    assert!(c.rho.iter().all(|x| x.hi != K::ZERO));
    let pair = (0..(8 * 128))
        .map(|idx| {
            let j = idx / 128;
            let b = idx % 128;
            K(if b < 64 {
                ((old[j] >> b) & 1) as u128
            } else {
                ((src[j] >> (b - 64)) & 1) as u128
            })
        })
        .collect::<Vec<_>>();
    let pt = [c.rho[2..9].to_vec(), c.rho[12..].to_vec()].concat();
    assert_eq!(c.x_claim, mpoly::mle_eval256(&pair, &pt));
    assert_eq!(
        c.g_claim,
        col_eval(
            &store.iter().map(|&v| v as u8).collect::<Vec<_>>(),
            &c.rho[12..]
        )
    );
    let mut bad = p.clone();
    bad.sc.sc.rounds[0].0[0].hi = bad.sc.sc.rounds[0].0[0].hi + K::ONE;
    assert!(store_stage_verify(
        &mut Transcript::new("store-field-lift"),
        &fq,
        &fj,
        claim,
        n,
        &bad
    )
    .is_err());
    codecs(enc, store_stage_from_bytes);
}
