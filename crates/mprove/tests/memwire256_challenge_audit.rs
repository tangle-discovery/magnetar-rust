//! Independent replay of the public Twist message schedule, including the
//! high halves of priors, round messages and terminal claims. No driver helper
//! is used for absorption or sampling here.
use mfield::{tower256::F256 as F, K};
use mhash::{dom, Transcript};
use mmem::twist::TwistTrace;
use mprove::memshape256::BoundSc;
use mprove::memwire256::*;

fn fields(t: &mut Transcript, xs: &[F]) {
    let bytes: Vec<u8> = xs.iter().flat_map(|x| x.canonical_bytes()).collect();
    t.absorb_bytes(dom::TWIST, &bytes);
}
fn draw(t: &mut Transcript, n: usize) -> Vec<F> {
    (0..n).map(|_| t.challenge_field256(dom::TWIST)).collect()
}
fn replay_sc(t: &mut Transcript, sc: &BoundSc, changed_high: &mut bool) {
    for (msg, &rho) in sc.sc.rounds.iter().zip(&sc.rho) {
        fields(t, &msg.0);
        assert_eq!(draw(t, 1)[0], rho, "round must absorb all 32 bytes first");
        assert_ne!(rho.hi, K::ZERO);
    }
    for c in &sc.sc.claims {
        t.absorb_u32(dom::TWIST, c.id as u32);
        let mut value = c.value;
        if *changed_high {
            value.hi = value.hi + K::ONE;
            *changed_high = false;
        }
        t.absorb_field256(dom::TWIST, value);
    }
}
fn replay(p: &TwistStageProof, params: &TwistStageParams, mutate: bool) -> F {
    let mut t = Transcript::new("current-field-schedule");
    t.absorb_bytes(dom::TWIST, b"Magnetar/Twist/F256/v2");
    assert_eq!(draw(&mut t, 6), p.q);
    assert_eq!(draw(&mut t, params.n), p.r_j);
    fields(&mut t, &p.prior);
    let mut change = false;
    for sc in &p.i2 {
        replay_sc(&mut t, sc, &mut change);
    }
    replay_sc(&mut t, &p.i3, &mut change);
    for (i, sc) in p.i1.iter().enumerate() {
        if !params.regs {
            t.absorb_field256(dom::TWIST, p.ram0_iota[i]);
        }
        replay_sc(&mut t, sc, &mut change);
    }
    for bits in &p.incw_bits {
        fields(&mut t, bits);
    }
    if let Some((q, j)) = &p.fresh_pts {
        assert_eq!(draw(&mut t, 6), *q);
        assert_eq!(draw(&mut t, params.n), *j);
        let (v, bits) = p.fresh.as_ref().unwrap();
        t.absorb_field256(dom::TWIST, *v);
        fields(&mut t, bits);
    }
    for s in 0..=params.p {
        for oh in &p.onehot[s] {
            let (r, c) = loop {
                let r = draw(&mut t, params.a / params.d);
                let c: Vec<_> = r.iter().map(|&x| F::ONE + x + x * x).collect();
                if c.iter().all(|&v| v != F::ZERO) {
                    break (r, c);
                }
            };
            assert_eq!(r, oh.r);
            assert_eq!(
                r.iter()
                    .zip(&c)
                    .map(|(&x, &v)| x * x * x * v.inv())
                    .collect::<Vec<_>>(),
                oh.r_prime
            );
            assert_eq!(c.iter().copied().fold(F::ONE, |a, b| a * b), oh.big_c);
            let _cycle_point = draw(&mut t, params.n);
            replay_sc(&mut t, &oh.sc, &mut change);
        }
        for ne in &p.nonempty[s] {
            let _cycle_point = draw(&mut t, params.n);
            replay_sc(&mut t, ne, &mut change);
        }
        let _cycle_point = draw(&mut t, params.n);
        fields(&mut t, &p.bitbind[s].bits);
        assert_eq!(draw(&mut t, params.a), p.bitbind[s].gamma);
        // A changed final terminal claim must affect the next stage even
        // though this stage has no later sum-check round to expose it.
        change = mutate && s == params.p;
        replay_sc(&mut t, &p.bitbind[s].sc, &mut change);
    }
    t.challenge_field256(dom::PCS)
}

#[test]
fn every_twist_draw_replays_full_field_message_order() {
    for (a, d, p, regs, code, row_low) in [
        (6, 2, 2, true, AUX_INC_REGS, false),
        (27, 3, 1, false, AUX_INC_RAM, false),
        (1, 1, 1, false, AUX_INC_SCAN, true),
    ] {
        let n = 3;
        let trace = TwistTrace {
            n,
            a,
            read_addrs: (0..p)
                .map(|s| (0..1 << n).map(|j| (j + s) % (1 << a)).collect())
                .collect(),
            write_addrs: (0..1 << n).map(|j| (j * 3) % (1 << a)).collect(),
            incs: (0..1 << n)
                .map(|j| 0xfedc_ba98_7654_3210u64.rotate_left(j as u32))
                .collect(),
            m0: vec![0],
        };
        let params = TwistStageParams {
            a,
            d,
            n,
            p,
            regs,
            log_words: 0,
            inc_code: code,
            prior_row_low: row_low,
        };
        let mut t = Transcript::new("current-field-schedule");
        let out = twist_stage_prove(&mut t, &trace, &params, &[], (0..=p as u32).collect());
        let next = t.challenge_field256(dom::PCS);
        assert_eq!(replay(&out.proof, &params, false), next);
        assert_ne!(
            replay(&out.proof, &params, true),
            next,
            "terminal high half must bind next stage"
        );
        let mut v = Transcript::new("current-field-schedule");
        twist_stage_verify(
            &mut v,
            &params,
            &(0..=p as u32).collect::<Vec<_>>(),
            &out.proof,
        )
        .unwrap();
        assert_eq!(v.challenge_field256(dom::PCS), next);
        for &r in out.proof.q.iter().chain(&out.proof.r_j) {
            assert_ne!(r.hi, K::ZERO);
        }
        println!("F256_SCHEDULE a={a} d={d} n={n} p={p}: all draws and terminal binding PASS");
    }
}
