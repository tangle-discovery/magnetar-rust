//! Independent replay of the Construction 2 message schedule over SHA-256.
use mfield::{tower256::F256, K};
use mhash::Transcript;
use mspartan::{dom, ChallengeSource, DualRelations, PolyId, R1cs, Segment,
               SegmentLayout, SimdR1cs, SparseMat, WitnessBits,
               virtual_spartan_prove, virtual_spartan_verify};

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Message(u32, Vec<F256>),
    Coin(u32, F256),
}

struct Recorder {
    ts: Transcript,
    events: Vec<Event>,
}

impl Recorder {
    fn new() -> Self {
        Self { ts: Transcript::new("vs-fs-scenario"), events: Vec::new() }
    }
}

impl ChallengeSource for Recorder {
    fn challenge_field(&mut self, _: u32) -> K {
        panic!("Construction 2 must draw full F256 coins")
    }
    fn challenge_field256(&mut self, domain: u32) -> F256 {
        let value = self.ts.challenge_field256(domain);
        self.events.push(Event::Coin(domain, value));
        value
    }
    fn absorb_fields256(&mut self, domain: u32, fields: &[F256]) {
        <Transcript as ChallengeSource>::absorb_fields256(&mut self.ts, domain, fields);
        self.events.push(Event::Message(domain, fields.to_vec()));
    }
}

fn instance(log_q: usize) -> (DualRelations, SegmentLayout, WitnessBits) {
    // Boolean w0 and w0+w1=x0, with x0=1 shared by all SIMD instances.
    let a = SparseMat::from_entries(4, 4, vec![(0, 0, K::ONE), (1, 0, K::ONE), (1, 2, K::ONE)]);
    let b = SparseMat::from_entries(4, 4, vec![(0, 0, K::ONE), (1, 1, K::ONE)]);
    let c = SparseMat::from_entries(4, 4, vec![(0, 0, K::ONE), (1, 3, K::ONE)]);
    let base = R1cs::new(a, b, c, 2, 1).unwrap();
    let simd = SimdR1cs::new(base, log_q).unwrap();
    let dual = DualRelations::new(simd.clone(), simd).unwrap();
    let layout = SegmentLayout::new((0..2).map(|i| Segment {
        id: PolyId::Segment(i), log_len: 0, suffix: i as u64, padding: false,
    }).collect()).unwrap();
    let rows: Vec<Vec<K>> = (0..1usize << log_q).map(|u| {
        vec![K::from_bool(u & 1 == 0), K::from_bool(u & 1 != 0)]
    }).collect();
    assert!(dual.sat(&rows, &vec![vec![K::ONE]; rows.len()]));
    (dual, layout, WitnessBits::from_k_rows(&rows, 2))
}

// This replayer uses only the primitive absorb API, not the new shared helper.
fn message(ts: &mut Transcript, domain: u32, fields: &[F256], events: &mut Vec<Event>) {
    ts.absorb_field256(domain, F256::from_k(K(fields.len() as u128)));
    for &field in fields {
        ts.absorb_field256(domain, field);
    }
    events.push(Event::Message(domain, fields.to_vec()));
}

fn coin(ts: &mut Transcript, domain: u32, events: &mut Vec<Event>) {
    events.push(Event::Coin(domain, ts.challenge_field256(domain)));
}

#[test]
fn every_vs_message_precedes_its_coin_and_full_terminal_tuple_precedes_alpha() {
    for log_q in [0, 1, 3] {
        let (dual, layout, w) = instance(log_q);
        let mut prover = Recorder::new();
        let pf = virtual_spartan_prove(&dual, &layout, &mut prover, &w, &[K::ONE]).unwrap();
        let mut verifier = Recorder::new();
        let claims = virtual_spartan_verify(&dual, &layout, &mut verifier, &[K::ONE], &pf).unwrap();
        assert_eq!(claims.len(), 2);
        assert_eq!(prover.events, verifier.events);

        let mut independent = Transcript::new("vs-fs-scenario");
        let mut expected = Vec::new();
        let n = dual.log_q() + dual.log_m();
        for domain in [dom::VS_TAU_BIN, dom::VS_TAU_FLD] {
            for _ in 0..n { coin(&mut independent, domain, &mut expected); }
        }
        for i in 0..n {
            message(&mut independent, dom::VS_RROW_BIN, &pf.outer[0][i], &mut expected);
            message(&mut independent, dom::VS_RROW_FLD, &pf.outer[1][i], &mut expected);
            if i < log_q {
                coin(&mut independent, dom::VS_RINST, &mut expected);
            } else {
                coin(&mut independent, dom::VS_RROW_BIN, &mut expected);
                coin(&mut independent, dom::VS_RROW_FLD, &mut expected);
            }
        }
        let terminals: Vec<F256> = pf.v.iter().flatten().copied().collect();
        assert_eq!(terminals.len(), 6);
        message(&mut independent, dom::VS_ALPHA, &terminals, &mut expected);
        for _ in 0..6 { coin(&mut independent, dom::VS_ALPHA, &mut expected); }
        for polynomial in &pf.inner {
            message(&mut independent, dom::VS_INNER, polynomial, &mut expected);
            coin(&mut independent, dom::VS_INNER, &mut expected);
        }
        message(&mut independent, dom::VS_INNER, &[pf.v_w], &mut expected);
        message(&mut independent, dom::VS_INNER, &pf.v_seg, &mut expected);
        assert_eq!(prover.events, expected);
        assert_eq!(prover.ts.challenge_field256(dom::PCS), independent.challenge_field256(dom::PCS));

        // Algebra-preserving round edits leave p(0)+p(1) unchanged; binding
        // must still reject their stale continuation, for each relation/round.
        for t in 0..2 {
            for r in 0..n {
                let mut bad = pf.clone();
                bad.outer[t][r][0] = bad.outer[t][r][0] + F256::ONE;
                assert!(virtual_spartan_verify(&dual, &layout, &mut Recorder::new(), &[K::ONE], &bad).is_err());
            }
            // Keep vA*vB+vC invariant, so the terminal identity alone cannot
            // detect this pair; stale batching/inner messages must reject it.
            let mut bad = pf.clone();
            bad.v[t][0] = bad.v[t][0] + F256::ONE;
            bad.v[t][2] = bad.v[t][2] + bad.v[t][1];
            assert!(virtual_spartan_verify(&dual, &layout, &mut Recorder::new(), &[K::ONE], &bad).is_err());
        }
        for r in 0..pf.inner.len() {
            let mut bad = pf.clone();
            bad.inner[r][0] = bad.inner[r][0] + F256::ONE;
            assert!(virtual_spartan_verify(&dual, &layout, &mut Recorder::new(), &[K::ONE], &bad).is_err());
        }
    }
}

#[test]
fn every_terminal_coordinate_affects_batching_challenge() {
    let values = [F256::ZERO; 6];
    let mut honest = Transcript::new("vs-terminal-batch");
    let mut events = Vec::new();
    message(&mut honest, dom::VS_ALPHA, &values, &mut events);
    let alpha = honest.challenge_field256(dom::VS_ALPHA);
    for i in 0..6 {
        let mut changed = values;
        changed[i] = changed[i] + F256::ONE;
        let mut ts = Transcript::new("vs-terminal-batch");
        <Transcript as ChallengeSource>::absorb_fields256(&mut ts, dom::VS_ALPHA, &changed);
        assert_ne!(alpha, ts.challenge_field256(dom::VS_ALPHA));
    }
}
