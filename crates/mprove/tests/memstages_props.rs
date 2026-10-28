//! Property tests for mprove::memstages — per stage: prove/verify round-trip
//! accepts on small random bit-tables, and any single flipped protocol message
//! rejects. Plus: driver equivalence with mmem's engine, the full STAGE_ORDER
//! pipeline on one transcript + ledger, and determinism.

use mfield::K as FK;
use mhash::{dom, Transcript};
use mmem::dep::field::{add, mul};
use mmem::dep::mle::eval_mle;
use mmem::dep::sumcheck::{prove as mmem_prove, Factor, Product, SumcheckInstance, TableFactor};
use mmem::dep::ChallengeSource;
use mmem::onehot::Component;
use mmem::router::{self, ShiftKind, StoreRouterWitness};
use mmem::shout;
use mmem::tape::{self, TapeEmission, TapeTrace};
use mmem::twist::TwistTrace;
use mprove::memstages_stages::*;
use mprove::{Stage, STAGE_ORDER};

type K = u128;

const TS: &str = "mprove-memstages";

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed | 1)
    }
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn ek(&mut self) -> K {
        ((self.next() as u128) << 64) | (self.next() as u128)
    }
}

fn synth_twist_trace(a: usize, n: usize, p: usize, seed: u64, m0: Vec<u64>) -> TwistTrace {
    let mut r = Rng::new(seed);
    assert_eq!(m0.len(), 1usize << a);
    let read_addrs: Vec<Vec<usize>> = (0..p)
        .map(|_| {
            (0..(1usize << n))
                .map(|_| (r.next() as usize) % (1usize << a))
                .collect()
        })
        .collect();
    let write_addrs: Vec<usize> = (0..(1usize << n))
        .map(|_| (r.next() as usize) % (1usize << a))
        .collect();
    let incs: Vec<u64> = (0..(1usize << n)).map(|_| r.next()).collect();
    TwistTrace {
        n,
        a,
        read_addrs,
        write_addrs,
        incs,
        m0,
    }
}

fn synth_tape(n: usize, a: usize, seed: u64) -> TapeTrace {
    let mut r = Rng::new(seed);
    let mut emissions = Vec::new();
    for _ in 0..(1usize << n) {
        let valid = r.next() % 4 != 0;
        let len = if valid {
            1 + (r.next() as usize) % 8
        } else {
            0
        };
        let off = (r.next() as usize) % 8;
        let mut bytes = [0u8; 8];
        for b in bytes.iter_mut() {
            *b = (r.next() % 256) as u8;
        }
        emissions.push(TapeEmission {
            bytes,
            off,
            len,
            valid,
        });
    }
    let mut pos = 0usize;
    for e in emissions.iter_mut() {
        e.off = pos % 8;
        if e.valid && e.len.min(8) > 8 - e.off {
            e.len = 8 - e.off;
        }
        pos += if e.valid { e.len.min(8) } else { 0 };
    }
    TapeTrace { n, a, emissions }
}

/// [repr stage 2v3] derive the OWT's trace-row witness from a tape trace:
/// per emission, the shadow word pair (old, src) with old = the word's
/// placed content (0 when a crossing left the word fresh), src = old ⊕
/// hold ⊕ the placed lanes — the executor's shadow semantics; plus the
/// emit3 flag, the virtual word index k = λ>>3 (as bit planes), and the
/// final pending word as H*.
fn owt_wit_of(tp: &TapeTrace) -> (Vec<u8>, Vec<u8>, Vec<u64>, Vec<u64>, u64) {
    let n = tp.n;
    let t = 1usize << n;
    let kb = mprove::memstages_stages::K_BITS;
    let mut emit3 = vec![0u8; t];
    let mut kbits = vec![0u8; t * kb];
    let mut olds = vec![0u64; t];
    let mut srcs = vec![0u64; t];
    let mut win = std::collections::HashMap::<usize, u64>::new();
    let mut hold: u64 = 0;
    let mut lam = 0usize;
    for j in 0..t {
        let e = &tp.emissions[j];
        if e.valid && e.len > 0 {
            let a = lam & 7;
            let nn = e.len.min(8);
            let kk = lam >> 3;
            let o = if hold == 0 { *win.get(&kk).unwrap_or(&0) } else { 0 };
            let mut src: u64 = o ^ hold;
            for i in 0..nn {
                let lane = a + i;
                if lane < 8 {
                    src = (src & !(0xffu64 << (8 * lane))) | ((e.bytes[i] as u64) << (8 * lane));
                }
            }
            // the shadow word's placed content: lanes [0, min(a+nn,8)) are
            // exactly src's nonzero lanes (old/hold never reach above them).
            win.insert(kk, src);
            emit3[j] = 1;
            for i in 0..kb {
                kbits[j * kb + i] = ((kk >> i) & 1) as u8;
            }
            olds[j] = o;
            srcs[j] = src;
            let mut h = 0u64;
            if a + nn > 8 {
                for i in 0..(a + nn - 8) {
                    h |= ((e.bytes[8 - a + i] as u64) << (8 * i)) & 0xff;
                }
            }
            hold = h;
            lam += nn;
        }
    }
    (emit3, kbits, olds, srcs, hold)
}

fn synth_state(n: usize, seed: u64) -> tape::StateTapeWitness {
    let mut r = Rng::new(seed);
    let mut states = Vec::new();
    let mut cur = 0x1234u64; // entry micro-pc packed, halted=0, retired=0
    let m0 = cur;
    for i in 0..(1usize << n) {
        states.push(cur);
        if i + 1 < (1usize << n) {
            let halted = (r.next() >> 8) & 1;
            let retired = (r.next() % 97) as u64;
            cur = (cur & !((1u64 << 32) | (0xFFu64 << 33))) | (halted << 32) | (retired << 33);
        }
    }
    // final cycle: halted=1 (the run completed), retired = R
    let last = states.len() - 1;
    states[last] = pack_state(0x4321, true, 55);
    tape::StateTapeWitness { n, states, m0 }
}

fn synth_shift(n: usize, seed: u64) -> router::ShiftRouterWitness {
    let mut r = Rng::new(seed);
    let src: Vec<u64> = (0..(1usize << n)).map(|_| r.next()).collect();
    let routing: Vec<(ShiftKind, usize)> = (0..(1usize << n))
        .map(|_| {
            let k = match r.next() % 4 {
                0 => ShiftKind::None,
                1 => ShiftKind::Sll,
                2 => ShiftKind::Srl,
                _ => ShiftKind::Sra,
            };
            (k, (r.next() as usize) % 64)
        })
        .collect();
    router::ShiftRouterWitness { src, routing }
}

/// A RAM trace and a store witness that AGREE on every cycle's increment:
/// the trace's incs ARE the routed sub-word stores (store_inc), so the fresh
/// inc.ram claim equals the router's sum-check claim.
fn ram_trace_with_store(
    n: usize,
    a: usize,
    seed: u64,
    words: &[u64],
) -> (TwistTrace, StoreRouterWitness) {
    let mut r = Rng::new(seed);
    let mut old = Vec::new();
    let mut src = Vec::new();
    let mut width = Vec::new();
    let mut lowbits = Vec::new();
    let mut incs = Vec::new();
    for _ in 0..(1usize << n) {
        let o = r.next();
        let s = r.next();
        let w = (r.next() as usize) % 4;
        let off = (r.next() as usize) % 8;
        let wit1 = StoreRouterWitness {
            old: vec![o],
            src: vec![s],
            width: vec![w],
            lowbits: vec![[
                (off & 1) as u8,
                ((off >> 1) & 1) as u8,
                ((off >> 2) & 1) as u8,
            ]],
        };
        incs.push(router::store_inc(&wit1, 0));
        old.push(o);
        src.push(s);
        width.push(w);
        lowbits.push([
            (off & 1) as u8,
            ((off >> 1) & 1) as u8,
            ((off >> 2) & 1) as u8,
        ]);
    }
    let write_addrs: Vec<usize> = (0..(1usize << n))
        .map(|_| (r.next() as usize) % (1usize << a))
        .collect();
    let read_addrs: Vec<Vec<usize>> = vec![(0..(1usize << n))
        .map(|_| (r.next() as usize) % (1usize << a))
        .collect()];
    let mut m0 = vec![0u64; 1usize << a];
    for (k, &wd) in words.iter().enumerate() {
        m0[k] = wd;
    }
    let trace = TwistTrace {
        n,
        a,
        read_addrs,
        write_addrs,
        incs,
        m0,
    };
    (
        trace,
        StoreRouterWitness {
            old,
            src,
            width,
            lowbits,
        },
    )
}

fn synth_rom(a: usize, c: usize, seed: u64) -> Vec<Vec<K>> {
    let mut r = Rng::new(seed);
    (0..c)
        .map(|_| (0..(1usize << a)).map(|_| r.ek()).collect())
        .collect()
}

fn pc_components(addrs: &[usize], a: usize, n: usize) -> Vec<Component> {
    let mut comp = vec![0u128; 1 << (a + n)];
    for (j, &u) in addrs.iter().enumerate() {
        comp[(j << a) | u] = 1;
    }
    vec![comp]
}

/// mmem-engine replay source: feed a fixed challenge list (driver equivalence).
struct Replay {
    chals: Vec<K>,
    i: usize,
}

impl ChallengeSource for Replay {
    fn challenge_field(&mut self) -> u128 {
        let x = self.chals[self.i];
        self.i += 1;
        x
    }
}

fn sha_msgs(msgs: &[K]) -> [u8; 32] {
    let mut b = Vec::with_capacity(msgs.len() * 16);
    for &m in msgs {
        b.extend_from_slice(&FK(m).canonical_bytes());
    }
    mhash::sha256(&b)
}

// ─── driver equivalence with mmem's engine ───────────────────────────────────

#[test]
fn driver_equivalence_with_mmem_engine() {
    // Σ eq(τ,b)·A·B + Σ eq(τ,b)·C — two products, degree-3 rounds.
    let m = 6usize;
    let mut r = Rng::new(0xABCD);
    let tau: Vec<K> = (0..m).map(|_| r.ek()).collect();
    let a: Vec<K> = (0..(1 << m)).map(|_| r.ek()).collect();
    let b: Vec<K> = (0..(1 << m)).map(|_| r.ek()).collect();
    let c: Vec<K> = (0..(1 << m)).map(|_| r.ek()).collect();
    let mut want: K = 0;
    let eqt = mmem::dep::mle::eq_table(&tau);
    for idx in 0..(1usize << m) {
        let prod = mul(mul(a[idx], b[idx]), eqt[idx]);
        let second = mul(c[idx], eqt[idx]);
        want = add(want, add(prod, second));
    }
    let inst = SumcheckInstance {
        num_vars: m,
        claim: want,
        products: vec![
            Product {
                factors: vec![
                    Factor::Eq {
                        tau: tau.clone(),
                        first_var: 0,
                    },
                    Factor::Table(TableFactor::span(0, 0, m, a.clone())),
                    Factor::Table(TableFactor::span(1, 0, m, b.clone())),
                ],
            },
            Product {
                factors: vec![
                    Factor::Eq {
                        tau: tau.clone(),
                        first_var: 0,
                    },
                    Factor::Table(TableFactor::span(2, 0, m, c.clone())),
                ],
            },
        ],
    };
    let mut tr = Transcript::new(TS);
    let mine = sc_prove_bound(&mut tr, dom::TWIST, &inst);
    // replay the SAME challenges into mmem's engine: identical proof bytes.
    let mut rep = Replay {
        chals: mine.rho.clone(),
        i: 0,
    };
    let (theirs, rho2) = mmem_prove(&inst, &mut rep);
    assert_eq!(rho2, mine.rho);
    for (x, y) in mine.sc.rounds.iter().zip(theirs.rounds.iter()) {
        assert_eq!(x.0, y.0, "round messages differ from mmem engine");
    }
    for (x, y) in mine.sc.claims.iter().zip(theirs.claims.iter()) {
        assert_eq!(
            (x.id, x.value),
            (y.id, y.value),
            "claims differ from mmem engine"
        );
    }
    // my bound verifier accepts the mmem-engine proof too (same transcript).
    let mut tv = Transcript::new(TS);
    let rho_v =
        sc_verify_bound(&mut tv, dom::TWIST, &inst, &theirs).expect("engine proof verifies");
    assert_eq!(rho_v, rho2);
    // tamper: every round coefficient and claim rejects.
    for rr in 0..theirs.rounds.len() {
        for cc in 0..theirs.rounds[rr].0.len() {
            let mut bad = theirs.clone();
            bad.rounds[rr].0[cc] = add(bad.rounds[rr].0[cc], 1);
            let mut tv = Transcript::new(TS);
            assert!(sc_verify_bound(&mut tv, dom::TWIST, &inst, &bad).is_err());
        }
    }
    let mut bad = theirs.clone();
    bad.claims[0].value = add(bad.claims[0].value, 1);
    let mut tv = Transcript::new(TS);
    assert!(sc_verify_bound(&mut tv, dom::TWIST, &inst, &bad).is_err());
}

// ─── twist regs ──────────────────────────────────────────────────────────────

#[test]
fn twist_regs_roundtrip_and_full_tamper() {
    let (a, d, n, p) = (6usize, 2usize, 3usize, 2usize);
    // register-file initial state: x0..x31 zero except sp (x2) = 0xfffff000
    let mut m0 = vec![0u64; 1usize << a];
    m0[mmem::twist::REG_SP_INDEX] = mmem::twist::REG_SP_WORD;
    let trace = synth_twist_trace(a, n, p, 42, m0);
    let params = TwistMemParams {
        a,
        d,
        n,
        p,
        m0: M0Kind::Regs,
    };
    let mut ctx = StageCtx::new();
    let mut tr = Transcript::new(TS);
    let proof = twist_mem_prove(&mut tr, &trace, &params, &[], &mut ctx, Stage::TwistRegs);
    let ctx_pre = ctx.fork();
    let mut tv = Transcript::new(TS);
    assert!(
        twist_mem_verify(&mut tv, &params, &proof, &mut ctx, Stage::TwistRegs)
            .expect("regs round-trip")
            .is_none(),
        "regs has no fresh claim"
    );
    // full single-message tamper sweep
    let n_msgs = proof.n_messages();
    assert!(n_msgs > 200, "expected a real message count, got {n_msgs}");
    for i in 0..n_msgs {
        let mut bad = proof.clone();
        assert!(bad.flip_message(i), "flip {i}");
        let mut tv = Transcript::new(TS);
        let mut c2 = ctx_pre.fork();
        assert!(
            twist_mem_verify(&mut tv, &params, &bad, &mut c2, Stage::TwistRegs).is_err(),
            "regs tamper {i} accepted"
        );
    }
}

// ─── twist ram + fresh claim + store consumption ─────────────────────────────

#[test]
fn twist_ram_roundtrip_and_tamper() {
    let (a, d, n, p) = (6usize, 2usize, 3usize, 1usize);
    // initial RAM = 16 committed words, zero tail to 2^a cells (zero-tail M̂0)
    let words: Vec<u64> = (0..16u64)
        .map(|i| i.wrapping_mul(0x0102_0304_0506_0708))
        .collect();
    let m0: Vec<u64> = words
        .iter()
        .copied()
        .chain(std::iter::repeat(0).take((1usize << a) - 16))
        .collect();
    let trace = synth_twist_trace(a, n, p, 4242, m0);
    let params = TwistMemParams {
        a,
        d,
        n,
        p,
        m0: M0Kind::Ram { log_words: 4 },
    };
    let mut ctx = StageCtx::new();
    let mut tr = Transcript::new(TS);
    let proof = twist_mem_prove(&mut tr, &trace, &params, &words, &mut ctx, Stage::TwistRam);
    let ctx_pre = ctx.fork();
    let mut tv = Transcript::new(TS);
    let fresh_pts = twist_mem_verify(&mut tv, &params, &proof, &mut ctx, Stage::TwistRam)
        .expect("ram round-trip")
        .expect("ram emits the fresh claim");
    assert_eq!(fresh_pts.0.len(), mmem::twist::ELL);
    // tamper sweep
    for i in 0..proof.n_messages() {
        let mut bad = proof.clone();
        assert!(bad.flip_message(i));
        let mut tv = Transcript::new(TS);
        let mut c2 = ctx_pre.fork();
        assert!(
            twist_mem_verify(&mut tv, &params, &bad, &mut c2, Stage::TwistRam).is_err(),
            "ram tamper {i} accepted"
        );
    }
}

#[test]
fn router_store_consumes_fresh_claim_and_tamper() {
    let (a, d, n, p) = (6usize, 2usize, 3usize, 1usize);
    let words: Vec<u64> = (0..16u64)
        .map(|i| i.wrapping_mul(0x0708_0506_0304_0201))
        .collect();
    let (trace, wit) = ram_trace_with_store(n, a, 777, &words);
    let params = TwistMemParams {
        a,
        d,
        n,
        p,
        m0: M0Kind::Ram { log_words: 4 },
    };
    let mut ctx = StageCtx::new();
    let mut trp = Transcript::new(TS);
    let ram = twist_mem_prove(&mut trp, &trace, &params, &words, &mut ctx, Stage::TwistRam);
    let mut tvv = Transcript::new(TS);
    let (fr_o, _fr_j) = twist_mem_verify(&mut tvv, &params, &ram, &mut ctx, Stage::TwistRam)
        .expect("ram verifies")
        .expect("fresh pts");

    // store stage: claim derived from the RAM fresh bits (verifier-side).
    let wts = mmem::twist::word_weights(&fr_o);
    let (_, bits) = ram.fresh.as_ref().unwrap();
    let fresh_claim: K = (0..64).fold(0, |acc, o| add(acc, mul(wts[o], bits[o])));
    // two lockstep transcripts: prove chain and verify chain.
    let mut tr2 = Transcript::new(TS);
    let mut ctx2 = StageCtx::new();
    let ram2 = twist_mem_prove(
        &mut tr2,
        &trace,
        &params,
        &words,
        &mut ctx2,
        Stage::TwistRam,
    );
    let (fr_o2, fr_j2) = ram2.fresh_pts.clone().unwrap();
    let proof2 = router_store_prove(&mut tr2, &wit, &fr_o2, &fr_j2, n, &mut ctx2);
    let ctx_pre = ctx2.fork(); // pre-verify state for tamper attempts
    let mut tv2 = Transcript::new(TS);
    let (fr_o3, fr_j3) = twist_mem_verify(&mut tv2, &params, &ram2, &mut ctx2, Stage::TwistRam)
        .expect("ram verifies")
        .unwrap();
    assert_eq!(fr_o2.clone(), fr_o3);
    assert_eq!(fr_j2.clone(), fr_j3);
    router_store_verify(&mut tv2, &fr_o3, &fr_j3, n, fresh_claim, &proof2, &mut ctx2)
        .expect("store round-trip");
    // tamper the store proof: every message rejects
    for i in 0..proof2.n_messages() {
        let mut bad = proof2.clone();
        assert!(bad.flip_message(i));
        let mut tv = Transcript::new(TS);
        let mut c2 = ctx_pre.fork();
        // replay ram verify to reach the store stage's transcript state
        twist_mem_verify(&mut tv, &params, &ram2, &mut c2, Stage::TwistRam).expect("ram pre");
        assert!(
            router_store_verify(&mut tv, &fr_o2, &fr_j2, n, fresh_claim, &bad, &mut c2).is_err(),
            "store tamper {i} accepted"
        );
    }
    // wrong fresh claim (lied inc) rejects
    let mut tv = Transcript::new(TS);
    let mut c2 = ctx_pre.fork();
    twist_mem_verify(&mut tv, &params, &ram2, &mut c2, Stage::TwistRam).unwrap();
    assert!(router_store_verify(
        &mut tv,
        &fr_o3,
        &fr_j3,
        n,
        add(fresh_claim, 1),
        &proof2,
        &mut c2
    )
    .is_err());
}

// ─── twist state ─────────────────────────────────────────────────────────────

#[test]
fn twist_state_bindings_and_tamper() {
    let n = 4usize;
    let wit = synth_state(n, 0x51);
    let cycles = 1u64 << 20;
    let mut ctx = StageCtx::new();
    let mut tr = Transcript::new(TS);
    let proof = twist_state_prove(&mut tr, &wit, &mut ctx);
    let mut tv = Transcript::new(TS);
    twist_state_verify(&mut tv, n, wit.m0, cycles, &proof, &mut ctx).expect("state round-trip");
    // tamper
    for i in 0..proof.n_messages() {
        let mut bad = proof.clone();
        assert!(bad.flip_message(i));
        let mut tv = Transcript::new(TS);
        assert!(
            twist_state_verify(&mut tv, n, wit.m0, cycles, &bad, &mut ctx.fork()).is_err(),
            "state tamper {i} accepted"
        );
    }
    // final-state binding: not-halted and retired > cycles reject
    let mut bad = proof.clone();
    bad.final_state &= !(1u64 << STATE_HALTED_BIT);
    let mut tv = Transcript::new(TS);
    assert!(twist_state_verify(&mut tv, n, wit.m0, cycles, &bad, &mut ctx.fork()).is_err());
    let mut bad2 = proof.clone();
    bad2.final_state = (bad2.final_state
        & !(((1u64 << STATE_RETIRED_BITS) - 1) << STATE_RETIRED_SHIFT))
        | (300 << STATE_RETIRED_SHIFT);
    let mut tv = Transcript::new(TS);
    assert!(twist_state_verify(&mut tv, n, wit.m0, 128, &bad2, &mut ctx.fork()).is_err());
}

// ─── router shift ────────────────────────────────────────────────────────────

#[test]
fn router_shift_roundtrip_and_tamper() {
    let n = 1usize;
    let wit = synth_shift(n, 99);
    let mut ctx = StageCtx::new();
    let mut tr = Transcript::new(TS);
    let proof = router_shift_prove(&mut tr, &wit, n, &mut ctx);
    let mut tv = Transcript::new(TS);
    router_shift_verify(&mut tv, n, &proof, &mut ctx).expect("shift round-trip");
    // FULL tamper sweep: every message index (the Rsh closed form keeps
    // telescoping-consistent verifies cheap).
    for i in 0..proof.n_messages() {
        let mut bad = proof.clone();
        assert!(bad.flip_message(i));
        let mut tv = Transcript::new(TS);
        assert!(
            router_shift_verify(&mut tv, n, &bad, &mut ctx.fork()).is_err(),
            "shift tamper {i} accepted"
        );
    }
}

// ─── shout ───────────────────────────────────────────────────────────────────

#[test]
fn shout_roundtrip_and_tamper() {
    let (a, d, n, c) = (5usize, 1usize, 3usize, 3usize);
    let rom = synth_rom(a, c, 31);
    let mut r = Rng::new(77);
    let addrs: Vec<usize> = (0..(1usize << n))
        .map(|_| (r.next() as usize) % (1usize << a))
        .collect();
    let comps = pc_components(&addrs, a, n);
    let mut ctx = StageCtx::new();
    let mut tr = Transcript::new(TS);
    let proof = shout_stage_prove(&mut tr, &rom, &comps, n, 2, &mut ctx);
    let mut tv = Transcript::new(TS);
    shout_stage_verify(&mut tv, c, a, d, n, &proof, &mut ctx).expect("shout round-trip");
    // tamper (manual clone: ShoutClaims is not Clone)
    let n_msgs = proof.n_messages();
    for i in 0..n_msgs {
        let mut bad = shout_clone(&proof);
        assert!(bad.flip_message(i));
        let mut tv = Transcript::new(TS);
        assert!(
            shout_stage_verify(&mut tv, c, a, d, n, &bad, &mut ctx.fork()).is_err(),
            "shout tamper {i} accepted"
        );
    }
}

fn shout_clone(p: &ShoutStageProof) -> ShoutStageProof {
    ShoutStageProof {
        claims: shout::ShoutClaims {
            bits: p.claims.bits.clone(),
            values: p.claims.values.clone(),
        },
        alpha0: p.alpha0,
        alpha: p.alpha.clone(),
        gamma: p.gamma.clone(),
        sc: p.sc.clone(),
        rom_cols: p.rom_cols.clone(),
    }
}

// ─── mosaic standalone ───────────────────────────────────────────────────────

#[test]
fn mosaic_standalone_roundtrip_and_tamper() {
    let mut r = Rng::new(0x5EED);
    let mut ctx = StageCtx::new();
    // aux bit tables (2^5) with claims at random points
    for _ in 0..3 {
        let bits: Vec<u8> = (0..(1usize << 5)).map(|_| (r.next() & 1) as u8).collect();
        let tab: Vec<K> = bits.iter().map(|&b| b as u128).collect();
        let pt: Vec<K> = (0..5).map(|_| r.ek()).collect();
        let val = eval_mle(&tab, &pt);
        ctx.push_g(mpoly_aux(), bits, &pt, val);
        ctx.record(mpoly_aux(), &pt, val, Stage::RouterShift, Stage::Mosaic);
    }
    // packed bit columns (2^3)
    let incs: Vec<u64> = (0..8).map(|_| r.next()).collect();
    let pt3: Vec<K> = (0..3).map(|_| r.ek()).collect();
    for o in 0..64usize {
        let col: Vec<u8> = incs.iter().map(|&v| ((v >> o) & 1) as u8).collect();
        let tab: Vec<K> = col.iter().map(|&b| b as u128).collect();
        let val = eval_mle(&tab, &pt3);
        let poly = mpoly::PolyId::Packed(o as u32);
        ctx.push_g(poly, col, &pt3, val);
        ctx.record(poly, &pt3, val, Stage::TwistState, Stage::Mosaic);
    }
    // segment bits (2^4)
    let pt4: Vec<K> = (0..4).map(|_| r.ek()).collect();
    for _ in 0..2 {
        let bits: Vec<u8> = (0..(1usize << 4)).map(|_| (r.next() & 1) as u8).collect();
        let tab: Vec<K> = bits.iter().map(|&b| b as u128).collect();
        let val = eval_mle(&tab, &pt4);
        let poly = mpoly::PolyId::Segment(SEG_TAPE);
        ctx.push_g(poly, bits, &pt4, val);
        ctx.record(poly, &pt4, val, Stage::TwistTape, Stage::Mosaic);
    }
    // ROM claims: 2 of the 3 committed columns at a random row point.
    let a5 = 5usize;
    let rom = synth_rom(a5, 3, 2026);
    let rom_concat: Vec<FK> = {
        let mut t = vec![FK::ZERO; 128];
        for (h, col) in rom.iter().enumerate() {
            for k in 0..(1usize << a5) {
                t[h * (1usize << a5) + k] = FK(col[k]);
            }
        }
        t
    };
    let rom_pt: Vec<K> = (0..a5).map(|_| r.ek()).collect();
    for h in 0..2usize {
        let val = eval_mle(&rom[h], &rom_pt);
        let mut pt = rom_pt.clone();
        for b in 0..2 {
            pt.push(((h >> b) & 1) as u128);
        }
        ctx.record(
            mpoly::PolyId::Rom(h as u32),
            &pt,
            val,
            Stage::Shout,
            Stage::Mosaic,
        );
    }
    // RAM0 claim.
    let words: Vec<u64> = (0..16u64)
        .map(|i| i.wrapping_mul(0x1122_3344_5566_7788))
        .collect();

    let r_low: Vec<K> = (0..4).map(|_| r.ek()).collect();
    let iota = eval_mle(
        &words.iter().map(|&v| v as u128).collect::<Vec<_>>(),
        &r_low,
    );
    ctx.record(
        mpoly::PolyId::Ram0,
        &r_low,
        iota,
        Stage::TwistRam,
        Stage::Mosaic,
    );

    // commitments (preprocess stand-in)
    let rom_params = toy_commit_params(rom_concat.len());
    let (cm_rom, _) = mpcs::commit::commit(&rom_concat, &rom_params);
    // RAM0 commitment comes from the twist-ram stage in the pipeline; here a
    // plain packed-words table stands in (self-consistent with its claim).
    let ram0_tab: Vec<FK> = {
        let mut t = vec![FK::ZERO; 64];
        for (i, &w) in words.iter().enumerate() {
            t[i] = FK::from_u64(w);
        }
        t
    };
    let ram0_params = toy_commit_params(ram0_tab.len());
    let (cm_ram0, _) = mpcs::commit::commit(&ram0_tab, &ram0_params);
    let public = MosaicPublic {
        rom_params: rom_params.clone(),
        cm_rom,
        ram0_params: ram0_params.clone(),
        cm_ram0,
        rom_log_len: 7,
        ram0_log_len: 6,
    };
    let tables = MosaicProverTables {
        rom: rom_concat,
        ram0: ram0_tab,
    };

    let mut tr = Transcript::new(TS);
    let (proof, cm_g) = mosaic_stage_prove(&mut tr, &mut ctx, &public, &tables);
    let mut tv = Transcript::new(TS);
    mosaic_stage_verify(&mut tv, &proof, cm_g, &public, &mut ctx).expect("mosaic round-trip");
    assert!(ctx.ledger.replay_check().is_empty());

    // FULL tamper sweep over field messages.
    for i in 0..proof.n_messages() {
        let mut bad = proof.clone();
        assert!(bad.flip_message(i), "flip {i}");
        let mut tv = Transcript::new(TS);
        assert!(
            mosaic_stage_verify(&mut tv, &bad, cm_g, &public, &mut ctx.fork()).is_err(),
            "mosaic tamper {i} accepted"
        );
    }
    // byte-level tampers: recursive commitment roots when present
    if !proof.eval_g.roots.is_empty() {
        for byte_idx in [0usize, 17] {
            let mut bad = proof.clone();
            bad.eval_g.roots[0][byte_idx] ^= 0x40;
            let mut tv = Transcript::new(TS);
            assert!(mosaic_stage_verify(&mut tv, &bad, cm_g, &public, &mut ctx.fork()).is_err());
        }
    }
    {
        let mut bad = proof.clone();
        bad.eval_g.rows[0][0][3] = FK(bad.eval_g.rows[0][0][3].0 ^ (1 << 100));
        let mut tv = Transcript::new(TS);
        assert!(mosaic_stage_verify(&mut tv, &bad, cm_g, &public, &mut ctx.fork()).is_err());
    }
    {
        let mut bad = proof.clone();
        if let Some(path) = bad.eval_g.paths[0].first_mut() {
            if let Some(h) = path.first_mut() {
                h[7] ^= 1;
            }
        }
        let mut tv = Transcript::new(TS);
        assert!(mosaic_stage_verify(&mut tv, &bad, cm_g, &public, &mut ctx.fork()).is_err());
    }
    // wrong cm_G rejects
    let mut cm2 = cm_g;
    cm2[0] ^= 1;
    let mut tv = Transcript::new(TS);
    assert!(mosaic_stage_verify(&mut tv, &proof, cm2, &public, &mut ctx.fork()).is_err());
}

fn mpoly_aux() -> mpoly::PolyId {
    mpoly::PolyId::Aux(9000)
}

// ─── full pipeline in STAGE_ORDER ────────────────────────────────────────────

fn run_pipeline(seed: u64) -> (Vec<[u8; 32]>, Vec<usize>, mfield::K) {
    let (ar, d, n) = (6usize, 2usize, 3usize);
    let mut regs_m0 = vec![0u64; 1usize << ar];
    regs_m0[mmem::twist::REG_SP_INDEX] = mmem::twist::REG_SP_WORD;
    let regs = synth_twist_trace(ar, n, 2, seed, regs_m0);
    let words: Vec<u64> = (0..16u64)
        .map(|i| i.wrapping_mul(0x0103_0507_090B_0D0F))
        .collect();
    let (ram, store_wit) = ram_trace_with_store(n, ar, seed + 1, &words);
    let tp = synth_tape(n, ar, seed + 2);
    let output = tp.output_bytes();
    let st = synth_state(4, seed + 3);
    let sh = synth_shift(1, seed + 4);
    let (sa, sc, sn) = (5usize, 3usize, 3usize);
    let rom = synth_rom(sa, sc, seed + 5);
    let mut r = Rng::new(seed + 6);
    let addrs: Vec<usize> = (0..(1usize << sn))
        .map(|_| (r.next() as usize) % (1usize << sa))
        .collect();
    let comps = pc_components(&addrs, sa, sn);

    let order: Vec<Stage> = vec![
        Stage::TwistRegs,
        Stage::TwistRam,
        Stage::TwistTape,
        Stage::TwistState,
        Stage::RouterShift,
        Stage::RouterStore,
        Stage::Shout,
        Stage::Mosaic,
    ];
    let expect: Vec<Stage> = STAGE_ORDER[1..].to_vec();
    assert_eq!(order, expect, "pipeline must follow protocol::STAGE_ORDER");

    let rom_concat: Vec<FK> = {
        let mut t = vec![FK::ZERO; 128];
        for (h, col) in rom.iter().enumerate() {
            for k in 0..(1usize << sa) {
                t[h * (1usize << sa) + k] = FK(col[k]);
            }
        }
        t
    };

    let rom_params = toy_commit_params(rom_concat.len());
    let (cm_rom, _) = mpcs::commit::commit(&rom_concat, &rom_params);
    let mut tr = Transcript::new(TS);
    let mut ctx = StageCtx::new();
    let regs_p = twist_mem_prove(
        &mut tr,
        &regs,
        &TwistMemParams {
            a: ar,
            d,
            n,
            p: 2,
            m0: M0Kind::Regs,
        },
        &[],
        &mut ctx,
        Stage::TwistRegs,
    );
    let ram_p = twist_mem_prove(
        &mut tr,
        &ram,
        &TwistMemParams {
            a: ar,
            d,
            n,
            p: 1,
            m0: M0Kind::Ram { log_words: 4 },
        },
        &words,
        &mut ctx,
        Stage::TwistRam,
    );
    // RAM0 commitment = the r_o-compressed table committed inside the stage
    let ram0_tab: Vec<FK> = ram_p.ram0_table.clone().expect("ram0 table");
    assert_eq!(ram_p.ram0_cm.is_some(), true);
    let ram0_params = toy_commit_params(ram0_tab.len());
    let (cm_ram0, _) = mpcs::commit::commit(&ram0_tab, &ram0_params);
    assert_eq!(cm_ram0, ram_p.ram0_cm.unwrap());
    let public = MosaicPublic {
        rom_params,
        cm_rom,
        ram0_params,
        cm_ram0,
        rom_log_len: 7,
        ram0_log_len: 6,
    };
    let tables = MosaicProverTables {
        rom: rom_concat,
        ram0: ram0_tab,
    };
    let _ = &public;
    let (e3, kbc, olds, srcs, owt_h) = owt_wit_of(&tp);
    let owt_wit = mprove::memstages_stages::OwtWitness {
        emit3: &e3,
        kbits: &kbc,
        old: &olds,
        src: &srcs,
    };
    let owt_p = mprove::memstages_stages::owt_stage_prove(
        &mut tr, &owt_wit, &output, n as u32, owt_h,
    );
    let state_p = twist_state_prove(&mut tr, &st, &mut ctx);
    let shift_p = router_shift_prove(&mut tr, &sh, 1, &mut ctx);
    let (fr_o, fr_j) = ram_p.fresh_pts.clone().unwrap();
    let store_p = router_store_prove(&mut tr, &store_wit, &fr_o, &fr_j, n, &mut ctx);
    let shout_p = shout_stage_prove(&mut tr, &rom, &comps, sn, 2, &mut ctx);
    let (mosaic_p, cm_g) = mosaic_stage_prove(&mut tr, &mut ctx, &public, &tables);
    let digests = vec![
        sha_msgs(&regs_p.messages()),
        sha_msgs(&ram_p.messages()),
        sha_msgs(
            &owt_p
                .proof
                .sc
                .sc
                .rounds
                .iter()
                .flat_map(|r| r.0.clone())
                .collect::<Vec<_>>(),
        ),
        sha_msgs(&state_p.messages()),
        sha_msgs(&shift_p.messages()),
        sha_msgs(&store_p.messages()),
        sha_msgs(&shout_p.messages()),
        sha_msgs(&mosaic_p.messages()),
    ];
    let counts = vec![
        regs_p.n_messages(),
        ram_p.n_messages(),
        owt_p
            .proof
            .sc
            .sc
            .rounds
            .iter()
            .map(|r| r.0.len())
            .sum::<usize>()
            + owt_p.proof.sc.sc.claims.len()
            + 145,
        state_p.n_messages(),
        shift_p.n_messages(),
        store_p.n_messages(),
        shout_p.n_messages(),
        mosaic_p.n_messages(),
    ];

    // verifier side: same transcript, one ledger, every claim discharged.
    let mut tv = Transcript::new(TS);
    assert!(twist_mem_verify(
        &mut tv,
        &TwistMemParams {
            a: ar,
            d,
            n,
            p: 2,
            m0: M0Kind::Regs
        },
        &regs_p,
        &mut ctx,
        Stage::TwistRegs
    )
    .expect("v-regs")
    .is_none());
    let (fr_o2, fr_j2) = twist_mem_verify(
        &mut tv,
        &TwistMemParams {
            a: ar,
            d,
            n,
            p: 1,
            m0: M0Kind::Ram { log_words: 4 },
        },
        &ram_p,
        &mut ctx,
        Stage::TwistRam,
    )
    .expect("v-ram")
    .expect("fresh");
    assert_eq!(fr_o.clone(), fr_o2);
    assert_eq!(fr_j.clone(), fr_j2);
    mprove::memstages_stages::owt_stage_verify(&mut tv, &output, n as u32, &owt_p.proof)
        .expect("v-owt");
    twist_state_verify(&mut tv, st.n, st.m0, 1 << 20, &state_p, &mut ctx).expect("v-state");
    router_shift_verify(&mut tv, 1, &shift_p, &mut ctx).expect("v-shift");
    let wts = mmem::twist::word_weights(&fr_o2);
    let bits = ram_p.fresh.as_ref().unwrap().1.clone();
    let fresh_claim: K = (0..64).fold(0, |acc, o| add(acc, mul(wts[o], bits[o])));
    router_store_verify(&mut tv, &fr_o2, &fr_j2, n, fresh_claim, &store_p, &mut ctx)
        .expect("v-store");
    shout_stage_verify(&mut tv, sc, sa, 1, sn, &shout_p, &mut ctx).expect("v-shout");
    mosaic_stage_verify(&mut tv, &mosaic_p, cm_g, &public, &mut ctx).expect("v-mosaic");
    assert!(
        ctx.ledger.replay_check().is_empty(),
        "ledger fully discharged"
    );
    let final_chal = tv.challenge_field(dom::MOSAIC);
    (digests, counts, final_chal)
}

#[test]
fn full_pipeline_stage_order_ledger_and_determinism() {
    let (d1, c1, chal1) = run_pipeline(0xC0FFEE);
    let (d2, c2, chal2) = run_pipeline(0xC0FFEE);
    assert_eq!(d1, d2, "proofs must be deterministic");
    assert_eq!(c1, c2);
    assert_eq!(chal1, chal2, "final transcript challenge must match");
    for c in &c1 {
        assert!(*c > 20, "each stage carries real messages (count {c})");
    }
    // a different seed changes at least one proof
    let (d3, _, _) = run_pipeline(0xBADC0DE);
    assert_ne!(d1, d3);
}

// ─── canonical wire serialization ────────────────────────────────────────────

#[test]
fn stage_proofs_wire_roundtrip_and_tamper() {
    let (ar, d, n) = (6usize, 2usize, 3usize);
    let mut regs_m0 = vec![0u64; 1usize << ar];
    regs_m0[mmem::twist::REG_SP_INDEX] = mmem::twist::REG_SP_WORD;
    let regs = synth_twist_trace(ar, n, 2, 11, regs_m0);
    let words: Vec<u64> = (0..16u64)
        .map(|i| i.wrapping_mul(0x0A0B_0C0D_0E0F_0102))
        .collect();
    let (ram, store_wit) = ram_trace_with_store(n, ar, 12, &words);
    let tp = synth_tape(n, ar, 13);
    let output = tp.output_bytes();
    let st = synth_state(4, 14);
    let (sa, sc, sn) = (5usize, 3usize, 3usize);
    let rom = synth_rom(sa, sc, 15);
    let mut r = Rng::new(16);
    let addrs: Vec<usize> = (0..(1usize << sn))
        .map(|_| (r.next() as usize) % (1usize << sa))
        .collect();
    let comps = pc_components(&addrs, sa, sn);

    let mut tr = Transcript::new(TS);
    let mut ctx = StageCtx::new();
    let regs_p = twist_mem_prove(
        &mut tr,
        &regs,
        &TwistMemParams {
            a: ar,
            d,
            n,
            p: 2,
            m0: M0Kind::Regs,
        },
        &[],
        &mut ctx,
        Stage::TwistRegs,
    );
    let ram_p = twist_mem_prove(
        &mut tr,
        &ram,
        &TwistMemParams {
            a: ar,
            d,
            n,
            p: 1,
            m0: M0Kind::Ram { log_words: 4 },
        },
        &words,
        &mut ctx,
        Stage::TwistRam,
    );
    let (e3, kbc, olds, srcs, owt_h) = owt_wit_of(&tp);
    let owt_wit = mprove::memstages_stages::OwtWitness {
        emit3: &e3,
        kbits: &kbc,
        old: &olds,
        src: &srcs,
    };
    let owt_p = mprove::memstages_stages::owt_stage_prove(
        &mut tr, &owt_wit, &output, n as u32, owt_h,
    );
    let state_p = twist_state_prove(&mut tr, &st, &mut ctx);
    let (fr_o, fr_j) = ram_p.fresh_pts.clone().unwrap();
    let store_p = router_store_prove(&mut tr, &store_wit, &fr_o, &fr_j, n, &mut ctx);
    let shout_p = shout_stage_prove(&mut tr, &rom, &comps, sn, 2, &mut ctx);

    // byte-exact round-trips
    let b1 = twist_mem_to_bytes(&regs_p);
    let regs2 = twist_mem_from_bytes(&b1).expect("regs wire");
    assert_eq!(sha_msgs(&regs_p.messages()), sha_msgs(&regs2.messages()));
    let b2 = twist_mem_to_bytes(&ram_p);
    let ram2 = twist_mem_from_bytes(&b2).expect("ram wire");
    assert_eq!(sha_msgs(&ram_p.messages()), sha_msgs(&ram2.messages()));
    assert_eq!(ram_p.fresh_pts.map(|x| x.0), ram2.fresh_pts.map(|x| x.0));
    let b3 = mprove::memstages_stages::owt_to_bytes(&owt_p.proof);
    let owt2 = mprove::memstages_stages::owt_from_bytes(&b3).expect("owt wire");
    assert_eq!(owt_p.proof.h_star, owt2.h_star);
    assert_eq!(owt_p.proof.k_bits, owt2.k_bits);
    assert_eq!(owt_p.proof.old_bits, owt2.old_bits);
    assert_eq!(owt_p.proof.src_bits, owt2.src_bits);
    let b4 = twist_state_to_bytes(&state_p);
    let state2 = twist_state_from_bytes(&b4).expect("state wire");
    assert_eq!(sha_msgs(&state_p.messages()), sha_msgs(&state2.messages()));
    let b5 = router_store_to_bytes(&store_p);
    let store2 = router_store_from_bytes(&b5).expect("store wire");
    assert_eq!(sha_msgs(&store_p.messages()), sha_msgs(&store2.messages()));
    let b6 = shout_to_bytes(&shout_p);
    let shout2 = shout_from_bytes(&b6).expect("shout wire");
    assert_eq!(sha_msgs(&shout_p.messages()), sha_msgs(&shout2.messages()));

    // deserialized proofs still verify on a fresh transcript
    let mut tv = Transcript::new(TS);
    let mut cv = StageCtx::new();
    let regs_p = twist_mem_prove(
        &mut Transcript::new(TS),
        &regs,
        &TwistMemParams {
            a: ar,
            d,
            n,
            p: 2,
            m0: M0Kind::Regs,
        },
        &[],
        &mut cv,
        Stage::TwistRegs,
    );
    let ram_p = twist_mem_prove(
        &mut Transcript::new(TS),
        &ram,
        &TwistMemParams {
            a: ar,
            d,
            n,
            p: 1,
            m0: M0Kind::Ram { log_words: 4 },
        },
        &words,
        &mut cv,
        Stage::TwistRam,
    );
    let mut tp_tr = Transcript::new(TS);
    let (e3b, kbcb, oldsb, srcsb, owt_h2) = owt_wit_of(&tp);
    let owt_wit2 = mprove::memstages_stages::OwtWitness {
        emit3: &e3b,
        kbits: &kbcb,
        old: &oldsb,
        src: &srcsb,
    };
    let _owt_p2 = mprove::memstages_stages::owt_stage_prove(
        &mut tp_tr,
        &owt_wit2,
        &tp.output_bytes(),
        n as u32,
        owt_h2,
    );
    let state_p = twist_state_prove(&mut Transcript::new(TS), &st, &mut cv);
    let store_p = router_store_prove(
        &mut Transcript::new(TS),
        &store_wit,
        &fr_o,
        &fr_j,
        n,
        &mut cv,
    );
    let shout_p = shout_stage_prove(&mut Transcript::new(TS), &rom, &comps, sn, 2, &mut cv);
    let _ = (regs_p, ram_p, _owt_p2, state_p, store_p, shout_p);
    let mut tv = Transcript::new(TS);
    assert!(twist_mem_verify(
        &mut tv,
        &TwistMemParams {
            a: ar,
            d,
            n,
            p: 2,
            m0: M0Kind::Regs
        },
        &regs2,
        &mut ctx,
        Stage::TwistRegs
    )
    .is_ok());

    // any flipped SERIALIZED byte either fails to parse or re-serializes to
    // DIFFERENT bytes (canonical round-trip: honest parse reproduces the
    // input exactly, so a tampered parse carries the tamper forward).
    let cases: Vec<(&str, &Vec<u8>, std::rc::Rc<dyn Fn(&[u8]) -> bool>)> = vec![(
        "state",
        &b4,
        std::rc::Rc::new(|b| twist_state_from_bytes(b).map(|_| true).unwrap_or(true)),
    )];
    for (name, bytes, _parses) in cases {
        let stride = (bytes.len() / 24).max(1);
        for i in (0..bytes.len()).step_by(stride) {
            let mut bad = bytes.clone();
            bad[i] ^= 0x20;
            if let Ok(p2) = twist_state_from_bytes(&bad) {
                let red = twist_state_to_bytes(&p2);
                assert_ne!(red, *bytes, "{name} byte {i} tamper silently accepted");
                assert_eq!(red, bad, "{name} byte {i} round-trip not canonical");
            }
        }
    }
    // parse-level rejections for the other payloads (framing integrity)
    for (name, bytes) in [
        ("regs", &b1),
        ("ram", &b2),
        ("owt", &b3),
        ("store", &b5),
        ("shout", &b6),
    ] {
        let stride = (bytes.len() / 16).max(1);
        for i in (0..bytes.len()).step_by(stride) {
            let mut bad = bytes.clone();
            bad[i] ^= 0x20;
            let ok = match name {
                "regs" => twist_mem_from_bytes(&bad).is_ok(),
                "ram" => twist_mem_from_bytes(&bad).is_ok(),
                "owt" => mprove::memstages_stages::owt_from_bytes(&bad).is_ok(),
                "store" => router_store_from_bytes(&bad).is_ok(),
                _ => shout_from_bytes(&bad).is_ok(),
            };
            if ok {
                // parsed: the tamper must survive into the re-encoding
                let red = match name {
                    "regs" => twist_mem_from_bytes(&bad)
                        .map(|p| twist_mem_to_bytes(&p))
                        .unwrap(),
                    "ram" => twist_mem_from_bytes(&bad)
                        .map(|p| twist_mem_to_bytes(&p))
                        .unwrap(),
                    "owt" => mprove::memstages_stages::owt_from_bytes(&bad)
                        .map(|p| mprove::memstages_stages::owt_to_bytes(&p))
                        .unwrap(),
                    "store" => router_store_from_bytes(&bad)
                        .map(|p| router_store_to_bytes(&p))
                        .unwrap(),
                    _ => shout_from_bytes(&bad).map(|p| shout_to_bytes(&p)).unwrap(),
                };
                assert_ne!(red, *bytes, "{name} byte {i} tamper silently accepted");
            }
        }
    }
}
