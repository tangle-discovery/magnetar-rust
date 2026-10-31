use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mspartan::virtual_spartan::{virtual_spartan_prove, virtual_spartan_verify, DualRelations};
use mspartan::{ChallengeSource, PolyId, R1cs, Segment, SegmentLayout, SimdR1cs, SparseMat};

#[derive(Debug, PartialEq)]
enum Event {
    Absorb(u32, Vec<u8>),
    Draw(u32, F256),
}
struct Record {
    ts: Transcript,
    events: Vec<Event>,
}
impl Record {
    fn new() -> Self {
        Self {
            ts: Transcript::new("Spartan-FS-repair"),
            events: vec![],
        }
    }
}
impl ChallengeSource for Record {
    fn absorb_bytes(&mut self, dom: u32, bytes: &[u8]) {
        self.events.push(Event::Absorb(dom, bytes.to_vec()));
        self.ts.absorb_bytes(dom, bytes);
    }
    fn challenge_field(&mut self, _: u32) -> K {
        panic!("all active draws must be F256")
    }
    fn challenge_field256(&mut self, dom: u32) -> F256 {
        let r = self.ts.challenge_field256(dom);
        self.events.push(Event::Draw(dom, r));
        r
    }
}
fn toy() -> R1cs {
    let a = SparseMat::from_entries(4, 4, vec![(0, 0, K::ONE), (1, 0, K::ONE), (1, 2, K::ONE)]);
    let b = SparseMat::from_entries(4, 4, vec![(0, 0, K::ONE), (1, 1, K::ONE)]);
    let c = SparseMat::from_entries(4, 4, vec![(0, 0, K::ONE), (1, 3, K::ONE)]);
    R1cs::new(a, b, c, 2, 1).unwrap()
}
fn challenge(events: &[Event], dom: u32) -> F256 {
    events
        .iter()
        .find_map(|e| {
            if let Event::Draw(d, r) = e {
                (*d == dom).then_some(*r)
            } else {
                None
            }
        })
        .unwrap()
}
fn edit(coeffs: &mut [F256], r: F256) {
    for (c, d) in coeffs
        .iter_mut()
        .zip([F256::ZERO, r, r + F256::ONE, F256::ONE])
    {
        *c = *c + d;
    }
}
fn terminal_order(events: &[Event], dom: u32, context: &[u8], values: usize) {
    let draw = events
        .iter()
        .position(|e| matches!(e,Event::Draw(d,_) if *d==dom))
        .unwrap();
    let Event::Absorb(d, bytes) = &events[draw - 1] else {
        panic!("terminal values must immediately precede draw")
    };
    assert_eq!(*d, dom);
    assert!(bytes.windows(context.len()).any(|w| w == context));
    let tail = &bytes[bytes.len() - values * 32 - 8..];
    assert_eq!(&tail[..8], &(values as u64).to_le_bytes());
}
#[test]
fn base_fresh_honest_adaptive_edit_and_terminal_binding() {
    let r = toy();
    let w = [K::ONE, K::ZERO];
    let x = [K::ONE];
    let mut p = Record::new();
    let proof = r.prove(&mut p, &w, &x).unwrap();
    let mut v = Record::new();
    r.verify(&mut v, &x, &proof).unwrap();
    assert_eq!(p.events, v.events);
    terminal_order(&p.events, dom::SPARTAN_R, b"spartan-outer-terminal-v1", 3);
    assert!(matches!(p.events.last(),Some(Event::Absorb(d,_)) if *d==dom::SPARTAN_INNER));
    let mut bad = proof.clone();
    edit(&mut bad.outer[0], challenge(&p.events, dom::SPARTAN_OUTER));
    assert!(r.verify(&mut Record::new(), &x, &bad).is_err());
    let mut bad = proof;
    bad.v_w = bad.v_w + F256::ONE;
    assert!(r.verify(&mut Record::new(), &x, &bad).is_err());
}
#[test]
fn simd_fresh_honest_adaptive_edit_and_terminal_binding() {
    let r = SimdR1cs::new(toy(), 1).unwrap();
    let w = vec![vec![K::ONE, K::ZERO]; 2];
    let x = vec![vec![K::ONE]; 2];
    let mut p = Record::new();
    let proof = r.prove(&mut p, &w, &x).unwrap();
    let mut v = Record::new();
    r.verify(&mut v, &x, &proof).unwrap();
    assert_eq!(p.events, v.events);
    terminal_order(&p.events, dom::SIMD_R, b"spartan-outer-terminal-v1", 3);
    assert!(matches!(p.events.last(),Some(Event::Absorb(d,_)) if *d==dom::SIMD_INNER));
    let mut bad = proof;
    edit(&mut bad.outer[0], challenge(&p.events, dom::SIMD_OUTER));
    assert!(r.verify(&mut Record::new(), &x, &bad).is_err());
}
#[test]
fn virtual_fresh_honest_adaptive_edit_dual_round_and_terminal_binding() {
    for log_q in [0, 1] {
        let dual = DualRelations::new(
            SimdR1cs::new(toy(), log_q).unwrap(),
            SimdR1cs::new(toy(), log_q).unwrap(),
        )
        .unwrap();
        let layout = SegmentLayout::new(vec![Segment {
            id: PolyId::Segment(0),
            log_len: 1,
            suffix: 0,
            padding: false,
        }])
        .unwrap();
        let w = mspartan::WitnessBits::from_k_rows(&vec![vec![K::ONE, K::ZERO]; 1 << log_q], 2);
        let x = [K::ONE];
        let mut p = Record::new();
        let proof = virtual_spartan_prove(&dual, &layout, &mut p, &w, &x).unwrap();
        let mut v = Record::new();
        virtual_spartan_verify(&dual, &layout, &mut v, &x, &proof).unwrap();
        assert_eq!(p.events, v.events);
        terminal_order(
            &p.events,
            dom::VS_ALPHA,
            b"virtual-spartan-outer-terminal-v1",
            6,
        );
        assert!(matches!(p.events.last(),Some(Event::Absorb(d,_)) if *d==dom::VS_INNER));
        let first_dom = if log_q == 0 {
            dom::VS_RROW_BIN
        } else {
            dom::VS_RINST
        };
        let draw = p
            .events
            .iter()
            .position(|e| matches!(e,Event::Draw(d,_) if *d==first_dom))
            .unwrap();
        assert!(matches!(p.events[draw-2],Event::Absorb(d,_) if d==dom::VS_RROW_BIN));
        assert!(matches!(p.events[draw-1],Event::Absorb(d,_) if d==dom::VS_RROW_FLD));
        let mut bad = proof;
        edit(&mut bad.outer[0][0], challenge(&p.events, first_dom));
        assert!(virtual_spartan_verify(&dual, &layout, &mut Record::new(), &x, &bad).is_err());
    }
}
