//! High-field regression gate for the exact memory/router/state source modules.
use mfield::{tower256::F256, K as PackedK};
use mhash::{dom, Transcript};
use mmem::dep::field::{from_u128 as f, ONE, ZERO};
use mmem::dep::mle::{eq_table, eval_mle};
use mmem::dep::sumcheck::{
    Factor, Product, RoundMsg, SumcheckInstance, SumcheckProof, TableClaim, TableFactor,
};
use mmem::twist::TwistTrace;
use mprove::{memstages_stages::*, memwire::*, memwire_stages::*, wire::SectionReader};
fn high(n: u128) -> F256 {
    F256 {
        lo: PackedK(n),
        hi: PackedK(n.rotate_left(57) | 1),
    }
}
fn instance() -> SumcheckInstance {
    SumcheckInstance {
        num_vars: 1,
        claim: high(3) + high(5),
        products: vec![Product {
            factors: vec![Factor::Table(TableFactor::span(
                7,
                0,
                1,
                vec![high(3), high(5)],
            ))],
        }],
    }
}
#[test]
fn full_field_bound_driver_and_low_only_replay() {
    let inst = instance();
    let mut tr = Transcript::new("field256-driver");
    let good = sc_prove_bound(&mut tr, dom::TWIST, &inst);
    assert!(good.rho.iter().all(|x| !x.hi.is_zero()));
    assert!(good.sc.claims.iter().any(|x| !x.value.hi.is_zero()));
    sc_verify_bound(
        &mut Transcript::new("field256-driver"),
        dom::TWIST,
        &inst,
        &good.sc,
    )
    .unwrap();
    let mut bad = good.sc.clone();
    bad.rounds[0].0[0].hi = bad.rounds[0].0[0].hi + PackedK::ONE;
    assert!(sc_verify_bound(
        &mut Transcript::new("field256-driver"),
        dom::TWIST,
        &inst,
        &bad
    )
    .is_err());
    // Independently construct a proof following the former low-field FS draw,
    // with the same absorbed polynomial and a correctly evaluated low-only terminal.
    let msg = vec![high(3), high(3) + high(5)];
    let mut old = Transcript::new("field256-driver");
    old.absorb_u32(dom::TWIST, msg.len() as u32);
    for &x in &msg {
        old.absorb_field256(dom::TWIST, x);
    }
    let low = F256::from_k(old.challenge_field(dom::TWIST));
    let replay = SumcheckProof {
        rounds: vec![RoundMsg(msg)],
        claims: vec![TableClaim {
            id: 7,
            value: eval_mle(&[high(3), high(5)], &[low]),
        }],
    };
    assert!(sc_verify_bound(
        &mut Transcript::new("field256-driver"),
        dom::TWIST,
        &inst,
        &replay
    )
    .is_err());
}
fn trace(regs: bool) -> (TwistTrace, TwistStageParams, Vec<u64>, Vec<u32>) {
    let n = 2;
    let a = if regs { 6 } else { 27 };
    let p = if regs { 2 } else { 1 };
    let mut m0 = vec![0; if regs { 64 } else { 1 }];
    if regs {
        m0[mmem::twist::REG_SP_INDEX] = mmem::twist::REG_SP_WORD;
    }
    let t = TwistTrace {
        n,
        a,
        read_addrs: (0..p)
            .map(|s| (0..4).map(|j| (j + s) % 4).collect())
            .collect(),
        write_addrs: vec![0, 1, 2, 3],
        incs: vec![7, 19, 0x987612344321ffff, 1 << 63],
        m0,
    };
    (
        t,
        TwistStageParams {
            a,
            d: if regs { 2 } else { 3 },
            n,
            p,
            log_words: if regs { 0 } else { 4 },
            regs,
            inc_code: if regs { AUX_INC_REGS } else { AUX_INC_RAM },
            prior_row_low: false,
        },
        vec![0; 16],
        (0..=p as u32).collect(),
    )
}
fn skip_sc(r: &mut SectionReader) {
    let n = r.u32().unwrap();
    for _ in 0..n {
        let m = r.u32().unwrap();
        r.take(m as usize * 32).unwrap();
    }
    let n = r.u32().unwrap();
    for _ in 0..n {
        r.u32().unwrap();
        r.take(32).unwrap();
    }
    let n = r.u32().unwrap();
    r.take(n as usize * 32).unwrap();
}
fn fresh_offset(b: &[u8]) -> usize {
    let mut r = SectionReader::new(b);
    r.take(6 * 32).unwrap();
    for _ in 0..2 {
        let n = r.u32().unwrap();
        r.take(n as usize * 32).unwrap();
    }
    let n = r.u32().unwrap();
    for _ in 0..n {
        skip_sc(&mut r);
    }
    skip_sc(&mut r);
    let n = r.u32().unwrap();
    for _ in 0..n {
        skip_sc(&mut r);
    }
    let n = r.u32().unwrap();
    r.take(n as usize * 32).unwrap();
    let n = r.u32().unwrap();
    for _ in 0..n {
        let m = r.u32().unwrap();
        r.take(m as usize * 32).unwrap();
    }
    r.pos
}
#[test]
fn regs_ram_high_field_roundtrip_tamper_and_canonical_tags() {
    for regs in [true, false] {
        let (trace, params, words, codes) = trace(regs);
        let out = twist_stage_prove(
            &mut Transcript::new("field256-twist"),
            &trace,
            &params,
            &words,
            codes.clone(),
        );
        assert!(out.proof.q.iter().all(|x| !x.hi.is_zero()));
        let b = twist_stage_to_bytes(&out.proof);
        let p = twist_stage_from_bytes(&b).unwrap();
        assert_eq!(b, twist_stage_to_bytes(&p));
        let claims =
            twist_stage_verify(&mut Transcript::new("field256-twist"), &params, &codes, &p)
                .unwrap();
        assert_eq!(claims.len(), out.claims.len());
        for (v, p) in claims.iter().zip(&out.claims) {
            assert_eq!((v.code, &v.point, v.value), (p.code, &p.point, p.value));
        }
        let mut bad = p.clone();
        bad.i2[0].sc.rounds[0].0[0].hi = bad.i2[0].sc.rounds[0].0[0].hi + PackedK::ONE;
        assert!(twist_stage_verify(
            &mut Transcript::new("field256-twist"),
            &params,
            &codes,
            &bad
        )
        .is_err());
        let off = fresh_offset(&b);
        assert_eq!(
            u32::from_le_bytes(b[off..off + 4].try_into().unwrap()),
            (!regs) as u32
        );
        for tag in (2..=255u32).chain([256, 65536, 1 << 24, u32::MAX]) {
            let mut bad = b.clone();
            bad[off..off + 4].copy_from_slice(&tag.to_le_bytes());
            assert!(twist_stage_from_bytes(&bad).is_err(), "accepted tag {tag}");
        }
    }
}
#[test]
fn arbitrary_high_codec_roundtrip() {
    let (_, params, words, codes) = trace(true);
    let (tr, _, _, _) = trace(true);
    let mut p = twist_stage_prove(
        &mut Transcript::new("high-codec"),
        &tr,
        &params,
        &words,
        codes,
    )
    .proof;
    p.q.fill(high(u128::MAX));
    p.r_j.fill(high(0));
    p.prior.fill(high(1));
    p.i3.rho.fill(high(1 << 127));
    p.i3.sc.claims[0].value = high(u128::MAX);
    p.fresh = Some((high(42), vec![high(17); 64]));
    p.fresh_pts = Some((vec![high(0); 6], vec![high(9); 2]));
    let b = twist_stage_to_bytes(&p);
    let q = twist_stage_from_bytes(&b).unwrap();
    assert_eq!(twist_stage_to_bytes(&q), b);
    assert_eq!(q.q, p.q);
    assert_eq!(q.fresh, p.fresh);
    assert_eq!(q.fresh_pts, p.fresh_pts);
}
#[test]
fn state_and_shift_high_field_roundtrips() {
    let bits = vec![vec![1, 0, 0, 1], vec![0; 4], vec![0; 4], vec![0; 4]];
    let out = state_stage_prove(&mut Transcript::new("high-state"), &bits, 4);
    assert!(out.rho.iter().all(|x| !x.hi.is_zero()));
    let b = state_stage_to_bytes(&out.proof);
    let p = state_stage_from_bytes(&b).unwrap();
    assert_eq!(state_stage_to_bytes(&p), b);
    state_stage_verify(&mut Transcript::new("high-state"), 4, 4, 2, &p).unwrap();
    let mut bad = p;
    bad.bits[0].hi = bad.bits[0].hi + PackedK::ONE;
    assert!(state_stage_verify(&mut Transcript::new("high-state"), 4, 4, 2, &bad).is_err());
    let src = [0x123456789abcdef0, 1 << 63, 19, u64::MAX];
    let lanes = vec![(1, 1); 4];
    let out = shift_stage_prove(&mut Transcript::new("high-shift"), &src, &src, &lanes, 2);
    let b = shift_stage_to_bytes(&out.proof);
    let p = shift_stage_from_bytes(&b).unwrap();
    assert_eq!(shift_stage_to_bytes(&p), b);
    shift_stage_verify(&mut Transcript::new("high-shift"), 2, &p).unwrap();
    let mut bad = p;
    bad.y_claim.hi = bad.y_claim.hi + PackedK::ONE;
    assert!(shift_stage_verify(&mut Transcript::new("high-shift"), 2, &bad).is_err());
}
#[test]
fn store_high_field_roundtrip() {
    let (old, src, width, low3, store) =
        ([1, 2, 3, 4], [9, 8, 7, 6], [0; 4], [[0; 3]; 4], [true; 4]);
    let fq = vec![high(7); 6];
    let fj = vec![high(11); 2];
    let eqj = eq_table(&fj);
    let weights = col_weights(&fq);
    let claim = (0..4).fold(ZERO, |a, j| {
        let inc = (old[j] ^ src[j]) & 255;
        a + eqj[j]
            * (0..64)
                .filter(|&o| (inc >> o) & 1 == 1)
                .fold(ZERO, |v, o| v + weights[o])
    });
    let w = StoreWit {
        old: &old,
        src: &src,
        width: &width,
        low3: &low3,
        store: &store,
    };
    let out = store_stage_prove(&mut Transcript::new("high-store"), &w, &fq, &fj, claim, 2);
    let b = store_stage_to_bytes(&out.proof);
    let p = store_stage_from_bytes(&b).unwrap();
    assert_eq!(store_stage_to_bytes(&p), b);
    store_stage_verify(&mut Transcript::new("high-store"), &fq, &fj, claim, 2, &p).unwrap();
    let mut bad = p;
    bad.sc.sc.rounds[0].0[0].hi = bad.sc.sc.rounds[0].0[0].hi + PackedK::ONE;
    assert!(
        store_stage_verify(&mut Transcript::new("high-store"), &fq, &fj, claim, 2, &bad).is_err()
    );
}
#[test]
fn store_sparse_matches_independent_dense_high_challenges() {
    use mmem::dep::{sumcheck::prove, ChallengeSource};
    struct Replay {
        point: Vec<F256>,
        i: usize,
    }
    impl ChallengeSource for Replay {
        fn challenge_field(&mut self) -> F256 {
            let r = self.point[self.i];
            self.i += 1;
            r
        }
    }
    let n = 1;
    let nc = 2;
    let (old, src, width, low3, store) = (
        [0x12345678u64, 0xffff],
        [0x87654321u64, 0xabc],
        [0usize; 2],
        [[0u8; 3]; 2],
        [true; 2],
    );
    let fq = vec![high(19); 6];
    let fj = vec![high(23)];
    let wts = col_weights(&fq);
    let ej = eq_table(&fj);
    let claim = (0..nc).fold(ZERO, |acc, j| {
        acc + ej[j]
            * (0..8)
                .filter(|&b| ((old[j] ^ src[j]) >> b) & 1 == 1)
                .fold(ZERO, |a, b| a + wts[b])
    });
    let w = StoreWit {
        old: &old,
        src: &src,
        width: &width,
        low3: &low3,
        store: &store,
    };
    let out = store_stage_prove(
        &mut Transcript::new("dense-high-store"),
        &w,
        &fq,
        &fj,
        claim,
        n,
    );
    let xv = (0..nc)
        .flat_map(|j| {
            (0..128).map(move |u| {
                f(if u < 64 {
                    ((old[j] >> u) & 1) as u128
                } else {
                    ((src[j] >> (u - 64)) & 1) as u128
                })
            })
        })
        .collect();
    let mut route = vec![ZERO; 1 << 12];
    let widths = [1, 2, 4, 8];
    for h in 0..4 {
        for u in 0..128 {
            for a in 0..8 {
                route[h | (u << 2) | (a << 9)] = if u < 64 {
                    let b = u / 8;
                    if b >= a && b < a + widths[h] {
                        wts[u]
                    } else {
                        ZERO
                    }
                } else {
                    let b = (u - 64) / 8;
                    if b < widths[h] && a + b < 8 {
                        wts[u - 64 + 8 * a]
                    } else {
                        ZERO
                    }
                };
            }
        }
    }
    let tab = |id, vars, vals| Factor::Table(TableFactor { id, vars, vals });
    let sel: Vec<F256> = (0..nc).flat_map(|_| [ONE, ZERO]).collect();
    let inst = SumcheckInstance {
        num_vars: 12 + n,
        claim,
        products: vec![Product {
            factors: vec![
                tab(0, (2..9).chain(12..12 + n).collect(), xv),
                tab(1, (12..12 + n).collect(), vec![ONE; nc]),
                tab(2, [vec![0], (12..12 + n).collect()].concat(), sel.clone()),
                tab(3, [vec![1], (12..12 + n).collect()].concat(), sel.clone()),
                tab(4, [vec![9], (12..12 + n).collect()].concat(), sel.clone()),
                tab(5, [vec![10], (12..12 + n).collect()].concat(), sel.clone()),
                tab(6, [vec![11], (12..12 + n).collect()].concat(), sel),
                tab(7, (0..12).collect(), route),
                Factor::Eq {
                    tau: fj,
                    first_var: 12,
                },
            ],
        }],
    };
    let (dense, rho) = prove(
        &inst,
        &mut Replay {
            point: out.proof.sc.rho.clone(),
            i: 0,
        },
    );
    assert_eq!(rho, out.proof.sc.rho);
    assert_eq!(dense.rounds.len(), out.proof.sc.sc.rounds.len());
    for (a, b) in dense.rounds.iter().zip(&out.proof.sc.sc.rounds) {
        assert_eq!(a.0, b.0);
    }
    for (a, b) in dense.claims.iter().zip(&out.proof.sc.sc.claims) {
        assert_eq!((a.id, a.value), (b.id, b.value));
    }
}
