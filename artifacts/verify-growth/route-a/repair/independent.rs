#![allow(dead_code)]
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mspartan::virtual_spartan::{virtual_spartan_prove, virtual_spartan_verify};
use mspartan::{
    DualRelations, PolyId, R1cs, Segment, SegmentLayout, SimdR1cs, SparseMat, WitnessBits,
};
use std::{fs, path::PathBuf};
include!("prefix_generated.rs");
fn hx(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn fv(x: F256) -> String {
    let mut b = x.lo.0.to_le_bytes().to_vec();
    b.extend_from_slice(&x.hi.0.to_le_bytes());
    hx(&b)
}
fn vals(v: &[F256]) -> String {
    v.iter().map(|x| fv(*x)).collect::<Vec<_>>().join("")
}
#[derive(Clone, Debug, PartialEq, Eq)]
enum Event {
    A(u32, Vec<u8>),
    D(u32, F256),
}
struct Trace {
    ts: Transcript,
    e: Vec<Event>,
    old: bool,
}
impl Trace {
    fn new(old: bool) -> Self {
        Self {
            ts: prefix(),
            e: vec![],
            old,
        }
    }
    fn draw(&mut self, d: u32) -> F256 {
        let x = self.ts.challenge_field256(d);
        self.e.push(Event::D(d, x));
        x
    }
    fn absorb(&mut self, d: u32, b: &[u8]) {
        self.e.push(Event::A(d, b.to_vec()));
        if !self.old {
            self.ts.absorb_bytes(d, b)
        }
    }
    fn challenge(&self, d: u32, n: usize) -> F256 {
        self.e
            .iter()
            .filter_map(|e| match e {
                Event::D(k, x) if *k == d => Some(*x),
                _ => None,
            })
            .nth(n)
            .unwrap()
    }
    fn write(&self, name: &str, expect: &[String]) {
        let mut s = String::new();
        for e in &self.e {
            s += &match e {
                Event::A(d, b) => format!("A {d} {}\n", hx(b)),
                Event::D(d, x) => format!("D {d} {}\n", fv(*x)),
            };
        }
        for e in expect {
            s += e;
            s += "\n";
        }
        fs::write(out().join(format!("{name}.trace")), s).unwrap();
    }
}
impl mspartan::ChallengeSource for Trace {
    fn absorb_bytes(&mut self, d: u32, b: &[u8]) {
        self.absorb(d, b)
    }
    fn challenge_field(&mut self, _: u32) -> K {
        panic!("legacy challenge")
    }
    fn challenge_field256(&mut self, d: u32) -> F256 {
        self.draw(d)
    }
}
impl msumcheck::ChallengeSource for Trace {
    fn absorb_bytes(&mut self, d: u32, b: &[u8]) {
        self.absorb(d, b)
    }
    fn challenge_field(&mut self, _: u32) -> K {
        panic!("legacy challenge")
    }
    fn challenge_field256(&mut self, d: u32) -> F256 {
        self.draw(d)
    }
}
fn out() -> PathBuf {
    PathBuf::from(std::env::var("AUDIT_OUT").unwrap())
}
fn vk() -> Vk {
    Vk {
        security_bits: 120,
        flags: 1,
        program_sha256: mhash::sha2::sha256(b"Route A independent library relation"),
        cm_rom: [0x31; 32],
        log_rows_rom: 6,
        cols_rom: mvm::rom::RomRow::width_bits(6) as u32,
        cm_ram0: [0x42; 32],
        log_words_ram: 12,
        entry_micro_pc: 0,
        machine_config_hash: protocol3::machine_constraint_hash(6),
    }
}
const INPUT: [u8; 32] = [0xa7; 32];
const OUTPUT: [u8; 8] = [0x51, 0x72, 0x93, 0xb4, 0xd5, 0xf6, 0x17, 0x38];
const CMG: [u8; 32] = [0xc3; 32];
fn prefix() -> Transcript {
    let mut ts = Transcript::new(C3_TRANSCRIPT);
    bind_c3_statement(&mut ts, &vk(), &INPUT, &OUTPUT, 8, 223, &CMG).unwrap();
    ts
}
// Separate specification encoder for prefix absorption. Compared against the
// actually executed extracted prefix through its next challenge and Python SHA256.
fn prefix_events() -> Vec<(u32, Vec<u8>)> {
    let v = vk();
    let extra = stage_extra_lens(8, 3, 6);
    let (ml, codes, l) = pcs::mosaic_layout_for(6, 8, &extra).unwrap();
    let ns = [
        (l - mpcs::ringswitch::PACK_VARS) as u32,
        (6 + v.cols_rom.next_power_of_two().trailing_zeros()).max(13) - 7,
        v.log_words_ram - 1,
    ];
    let ps = [
        mpcs::params::params_for_log_len(ns[0]),
        mpcs::params::params_for_log_len_lagrange(ns[1]),
        mpcs::params::params_for_log_len_lagrange(ns[2]),
    ];
    let mut g = Vec::new();
    g.extend_from_slice(&(l as u32).to_le_bytes());
    g.extend_from_slice(&(ml.n_components() as u32).to_le_bytes());
    for (i, code) in codes.iter().enumerate() {
        g.extend_from_slice(&code.to_le_bytes());
        g.extend_from_slice(&(ml.log_len(i) as u32).to_le_bytes());
        g.extend_from_slice(&(ml.suffix_len(i) as u32).to_le_bytes());
        g.extend_from_slice(&ml.suffix(i).to_le_bytes());
    }
    for (n, p) in ns.iter().zip(&ps) {
        for x in [
            *n,
            p.queries as u32,
            p.log_inv_rate,
            match p.basis {
                mpcs::rs::PcsBasis::Tensor => 0,
                mpcs::rs::PcsBasis::Lagrange => 1,
            },
            p.dims.len() as u32,
        ] {
            g.extend_from_slice(&x.to_le_bytes());
        }
        for (mu, nu) in &p.dims {
            g.extend_from_slice(&mu.to_le_bytes());
            g.extend_from_slice(&nu.to_le_bytes());
        }
    }
    let mut e = vec![(dom::PROOF_INIT, v.to_bytes())];
    // Transcript::absorb_u32 uses BE, unlike geometry's on-wire LE.
    for n in [
        mpcs::params::QUERIES as u32,
        mpcs::params::LOG_INV_RATE,
        mpcs::ringswitch::PACK_VARS as u32,
    ] {
        e.push((dom::PROOF_INIT, n.to_be_bytes().to_vec()));
    }
    let mut h = b"MAGP".to_vec();
    for n in [1u32, 8, 223] {
        h.extend_from_slice(&n.to_le_bytes());
    }
    e.extend([
        (dom::PROOF_INIT, g),
        (dom::PROOF_INIT, INPUT.to_vec()),
        (dom::PROOF_INIT, OUTPUT.to_vec()),
        (dom::PROOF_INIT, h),
        (dom::PROOF_INIT, 3u32.to_be_bytes().to_vec()),
        (dom::PCS, CMG.to_vec()),
    ]);
    e
}
fn expect(d: u32, c: &str, shape: &[u64], round: usize, v: &[F256]) -> String {
    format!(
        "E {d} {c} {} {round} {}",
        shape
            .iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join(","),
        vals(v)
    )
}
fn rounds(d: u32, n: usize, deg: usize, rps: &[Vec<F256>]) -> Vec<String> {
    rps.iter()
        .enumerate()
        .map(|(i, r)| expect(d, "sumcheck-round-v1", &[n as u64, deg as u64], i, r))
        .collect()
}
fn edit(p: &mut [F256], r: F256) {
    let old = p.to_vec();
    let delta = [F256::ZERO, r, r + F256::ONE, F256::ONE];
    for (a, b) in p.iter_mut().zip(delta) {
        *a = *a + b;
    }
    assert_eq!(
        eval(&old, F256::ZERO) + eval(&old, F256::ONE),
        eval(p, F256::ZERO) + eval(p, F256::ONE)
    );
    assert_eq!(eval(&old, r), eval(p, r));
    assert_ne!(old, p);
}
fn eval(p: &[F256], r: F256) -> F256 {
    p.iter().rev().fold(F256::ZERO, |a, c| a * r + *c)
}
fn base(unsat: bool) -> R1cs {
    if unsat {
        R1cs::new(
            SparseMat::from_entries(2, 2, vec![]),
            SparseMat::from_entries(2, 2, vec![]),
            SparseMat::from_entries(2, 2, vec![(0, 1, K::ONE)]),
            1,
            0,
        )
        .unwrap()
    } else {
        R1cs::new(
            SparseMat::from_entries(4, 4, vec![(0, 0, K::ONE), (1, 2, K::ONE)]),
            SparseMat::from_entries(4, 4, vec![(0, 0, K::ONE), (1, 2, K::ONE)]),
            SparseMat::from_entries(4, 4, vec![(0, 0, K::ONE), (1, 2, K::ONE)]),
            2,
            1,
        )
        .unwrap()
    }
}
fn record_pf(name: &str, words: &[F256]) {
    fs::write(
        out().join(format!("{name}.bin")),
        words
            .iter()
            .flat_map(|x| x.canonical_bytes())
            .collect::<Vec<_>>(),
    )
    .unwrap();
}
fn flat(p: &mspartan::SpartanProof) -> Vec<F256> {
    p.outer
        .iter()
        .flatten()
        .chain(p.v.iter())
        .chain(p.inner.iter().flatten())
        .chain(std::iter::once(&p.v_w))
        .copied()
        .collect()
}
fn run_base() {
    let r = base(false);
    let w = [K::ONE, K::ZERO];
    let x = [K::ONE];
    assert!(r.sat(&w, &x));
    let mut p = Trace::new(false);
    let pf = r.prove(&mut p, &w, &x).unwrap();
    let mut v = Trace::new(false);
    let cl = r.verify(&mut v, &x, &pf).unwrap();
    assert_eq!(p.e, v.e);
    assert_eq!(cl.value, mpoly::mle_eval256(&w, &cl.point));
    let mut ex = rounds(dom::SPARTAN_OUTER, 2, 3, &pf.outer);
    ex.push(expect(
        dom::SPARTAN_R,
        "spartan-outer-terminal-v1",
        &[2, 2],
        2,
        &pf.v,
    ));
    ex.extend(rounds(dom::SPARTAN_INNER, 2, 2, &pf.inner));
    ex.push(expect(
        dom::SPARTAN_INNER,
        "spartan-inner-terminal-v1",
        &[2, 2],
        2,
        &[pf.v_w],
    ));
    p.write("base", &ex);
    record_pf("base-honest", &flat(&pf));
    for i in 0..2 {
        let mut bad = pf.clone();
        let rr = p.challenge(dom::SPARTAN_OUTER, i);
        edit(&mut bad.outer[i], rr);
        let e = r.verify(&mut Trace::new(false), &x, &bad);
        assert!(e.is_err());
        record_pf(&format!("base-adaptive-{i}"), &flat(&bad));
        println!(
            "BASE_FRESH_ADAPTIVE round={i} current_r={} reject={:?}",
            fv(rr),
            e.err()
        );
    }
    // Same repaired code with ONLY message absorption disabled calibrates the ruler.
    let mut old = Trace::new(true);
    let mut q = r.prove(&mut old, &w, &x).unwrap();
    edit(&mut q.outer[0], old.challenge(dom::SPARTAN_OUTER, 0));
    assert!(r.verify(&mut Trace::new(true), &x, &q).is_ok());
    println!("BASE_OLD_MODE_D_ACCEPT");
}
fn run_simd() {
    for s in [0usize, 1, 2] {
        let r = SimdR1cs::new(base(false), s).unwrap();
        let w = vec![vec![K::ONE, K::ZERO]; 1 << s];
        let x = vec![vec![K::ONE]; 1 << s];
        let mut p = Trace::new(false);
        let pf = r.prove(&mut p, &w, &x).unwrap();
        let mut v = Trace::new(false);
        let c = r.verify(&mut v, &x, &pf).unwrap();
        assert_eq!(p.e, v.e);
        assert_eq!(c.value, F256::ONE + c.rcol[0]);
        let n = s + 2;
        let mut ex = rounds(dom::SIMD_OUTER, n, 3, &pf.outer);
        ex.push(expect(
            dom::SIMD_R,
            "spartan-outer-terminal-v1",
            &[n as u64, 2],
            n,
            &pf.v,
        ));
        ex.extend(rounds(dom::SIMD_INNER, 2, 2, &pf.inner));
        ex.push(expect(
            dom::SIMD_INNER,
            "spartan-inner-terminal-v1",
            &[n as u64, 2],
            2,
            &[pf.v_w],
        ));
        p.write(&format!("simd-{s}"), &ex);
        for i in 0..n {
            let mut bad = pf.clone();
            edit(&mut bad.outer[i], p.challenge(dom::SIMD_OUTER, i));
            assert!(r.verify(&mut Trace::new(false), &x, &bad).is_err());
        }
        println!("SIMD_FRESH_HONEST_ACCEPT s={s} adaptive_reject={n}");
    }
}
fn run_virtual() {
    for sparse in [false, true] {
        std::env::set_var("MAGNETAR_SPARSE_OUTER", if sparse { "1" } else { "0" });
        for s in [0usize, 1, 2] {
            let dual = DualRelations::new(
                SimdR1cs::new(base(false), s).unwrap(),
                SimdR1cs::new(base(false), s).unwrap(),
            )
            .unwrap();
            let layout = SegmentLayout::new(vec![
                Segment {
                    id: PolyId::Segment(3),
                    log_len: 0,
                    suffix: 0,
                    padding: false,
                },
                Segment {
                    id: PolyId::Aux(9),
                    log_len: 0,
                    suffix: 1,
                    padding: true,
                },
            ])
            .unwrap();
            let w = WitnessBits::from_k_rows(&vec![vec![K::ONE, K::ZERO]; 1 << s], 2);
            let x = [K::ONE];
            let mut p = Trace::new(false);
            let pf = virtual_spartan_prove(&dual, &layout, &mut p, &w, &x).unwrap();
            let mut v = Trace::new(false);
            virtual_spartan_verify(&dual, &layout, &mut v, &x, &pf).unwrap();
            assert_eq!(p.e, v.e);
            let n = s + 2;
            let mut ex = Vec::new();
            for i in 0..n {
                for (t, d) in [dom::VS_RROW_BIN, dom::VS_RROW_FLD].iter().enumerate() {
                    ex.push(expect(
                        *d,
                        "virtual-spartan-outer-round-v1",
                        &[s as u64, 2, 3],
                        i,
                        &pf.outer[t][i],
                    ));
                }
            }
            ex.push(expect(
                dom::VS_ALPHA,
                "virtual-spartan-outer-terminal-v1",
                &[s as u64, 2],
                n,
                &pf.v.iter().flatten().copied().collect::<Vec<_>>(),
            ));
            ex.extend(rounds(dom::VS_INNER, 2, 2, &pf.inner));
            let mut vals = vec![pf.v_w];
            vals.extend(&pf.v_seg);
            ex.push(expect(
                dom::VS_INNER,
                "virtual-spartan-inner-terminal-v1",
                &[s as u64, 2, 2, 0, 3, 0, 0, 0, 1, 9, 0, 1, 1],
                2,
                &vals,
            ));
            p.write(&format!("virtual-{s}-{sparse}"), &ex);
            for t in 0..2 {
                for i in 0..n {
                    let d = if i < s {
                        dom::VS_RINST
                    } else {
                        [dom::VS_RROW_BIN, dom::VS_RROW_FLD][t]
                    };
                    let idx = if i < s { i } else { i - s };
                    let mut bad = pf.clone();
                    edit(&mut bad.outer[t][i], p.challenge(d, idx));
                    assert!(virtual_spartan_verify(
                        &dual,
                        &layout,
                        &mut Trace::new(false),
                        &x,
                        &bad
                    )
                    .is_err());
                }
            }
            println!(
                "VS_FRESH_HONEST_ACCEPT s={s} sparse={sparse} adaptive_reject={}",
                2 * n
            );
        }
    }
}
fn run_unsat() {
    let r = base(true);
    let w = [K::ZERO];
    let x = [];
    assert!(!r.sat(&w, &x));
    for old in [true, false] {
        let mut p = Trace::new(old);
        let mut pf = r.prove(&mut p, &w, &x).unwrap();
        let rr = p.challenge(dom::SPARTAN_OUTER, 0);
        let sum = pf.outer[0].iter().skip(1).fold(F256::ZERO, |a, c| a + *c);
        assert_ne!(sum, F256::ZERO);
        let value = eval(&pf.outer[0], rr);
        pf.outer[0][0] = pf.outer[0][0] + sum * rr;
        pf.outer[0][1] = pf.outer[0][1] + sum;
        assert_eq!(eval(&pf.outer[0], rr), value);
        assert_eq!(
            pf.outer[0].iter().skip(1).fold(F256::ZERO, |a, c| a + *c),
            F256::ZERO
        );
        let mut verification = Trace::new(old);
        let got = r.verify(&mut verification, &x, &pf);
        let drawn = verification.challenge(dom::SPARTAN_OUTER, 0);
        if old {
            assert_eq!(rr, drawn);
        } else {
            assert_ne!(rr, drawn);
            println!("UNSAT_REPAIRED_RECOMPUTED_CHALLENGE {}", fv(drawn));
        }
        record_pf(
            if old {
                "unsat-old-forgery"
            } else {
                "unsat-repaired-attempt"
            },
            &flat(&pf),
        );
        if old {
            let cl = got.unwrap();
            assert_eq!(cl.value, F256::ZERO);
            println!("UNSAT_0_TIMES_0_EQ_1_OLD_MODE_ACCEPT current_r={}", fv(rr));
        } else {
            assert!(got.is_err());
            println!(
                "UNSAT_0_TIMES_0_EQ_1_REAL_TRANSCRIPT_REJECT current_r={} error={:?}",
                fv(rr),
                got.err()
            );
        }
    }
}
fn scfinal(x: &[Vec<F256>]) -> F256 {
    x.iter()
        .map(|p| p.iter().copied().fold(F256::ONE, |a, b| a * b))
        .fold(F256::ZERO, |a, b| a + b)
}
fn run_sumcheck() {
    let products = vec![vec![
        (0..8).map(|i| K(i + 1)).collect::<Vec<_>>(),
        (0..8).map(|i| K(i * 3 + 2)).collect::<Vec<_>>(),
        (0..8).map(|i| K(i * 5 + 9)).collect::<Vec<_>>(),
    ]];
    let sum = (0..8)
        .map(|i| F256::from_k(products[0][0][i] * products[0][1][i] * products[0][2][i]))
        .fold(F256::ZERO, |a, b| a + b);
    let mut a = Trace::new(false);
    let (p, f) = msumcheck::prove(products.clone(), &mut a, dom::MOSAIC).unwrap();
    let mut b = Trace::new(false);
    msumcheck::verify(sum, &p, 3, scfinal(&f), &mut b, dom::MOSAIC).unwrap();
    assert_eq!(a.e, b.e);
    a.write("generic", &rounds(dom::MOSAIC, 3, 3, &p));
    for i in 0..3 {
        let mut bad = p.clone();
        edit(&mut bad[i], a.challenge(dom::MOSAIC, i));
        assert!(msumcheck::verify(
            sum,
            &bad,
            3,
            scfinal(&f),
            &mut Trace::new(false),
            dom::MOSAIC
        )
        .is_err());
    }
    let cps = products
        .into_iter()
        .map(|p| p.into_iter().map(msumcheck::CFactor::from).collect())
        .collect();
    let mut c = Trace::new(false);
    let (pc, fc) = msumcheck::prove_compact(cps, 3, &mut c, dom::MOSAIC, 1).unwrap();
    assert_eq!(p, pc);
    assert_eq!(f, fc);
    assert_eq!(a.e, c.e);
    c.write("compact", &rounds(dom::MOSAIC, 3, 3, &pc));
    let cps = vec![vec![
        msumcheck::CFactor::tab(vec![K(3), K(7)], vec![0]),
        msumcheck::CFactor::tab(vec![K(2), K(8)], vec![0]),
    ]];
    let mut t = Trace::new(false);
    let (p, f) = msumcheck::prove_compact_hinted(cps, &[], 3, &mut t, dom::SHOUT, 1).unwrap();
    let ds = [2, 1, 1];
    let mut v = Trace::new(false);
    msumcheck::verify_sched(F256::ZERO, &p, &ds, scfinal(&f), &mut v, dom::SHOUT).unwrap();
    assert_eq!(t.e, v.e);
    let e = p
        .iter()
        .zip(ds)
        .enumerate()
        .map(|(i, (p, d))| expect(dom::SHOUT, "sumcheck-round-v1", &[3, d as u64], i, p))
        .collect::<Vec<_>>();
    t.write("compact-scheduled", &e);
    println!("GENERIC_COMPACT_SCHEDULED_ACCEPT");
}
include!("vm_modes.rs");
fn main() {
    if vm_mode() {
        return;
    }
    fs::create_dir_all(out()).unwrap();
    let pe = prefix_events();
    let mut replay = Transcript::new(C3_TRANSCRIPT);
    let mut buf = format!("DOMAIN {C3_TRANSCRIPT}\n");
    for (d, b) in &pe {
        replay.absorb_bytes(*d, b);
        buf += &format!("A {d} {}\n", hx(b));
    }
    let mut real = prefix();
    let a = real.challenge_field256(dom::SPARTAN_TAU);
    assert_eq!(a, replay.challenge_field256(dom::SPARTAN_TAU));
    buf += &format!("D {} {}\n", dom::SPARTAN_TAU, fv(a));
    fs::write(out().join("prefix.trace"), buf).unwrap();
    fs::write(out().join("input.bin"), INPUT).unwrap();
    fs::write(out().join("vk.bin"), vk().to_bytes()).unwrap();
    fs::write(out().join("public-output.bin"), OUTPUT).unwrap();
    fs::write(out().join("cm-g.bin"), CMG).unwrap();
    run_base();
    run_simd();
    run_virtual();
    run_sumcheck();
    run_unsat();
    println!("INDEPENDENT_REPAIR_LIBRARY_AUDIT_PASS");
}
