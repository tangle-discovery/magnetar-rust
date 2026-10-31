//! BinaryShout over the shared F256: native weights/points, chained encoding
//! reductions, and the paper §4.4 refined collision check. The committed OHF
//! bit table uses cycle-low/address-high order; its bit-valued PCS relation is
//! a premise. Every terminal is returned to that SAME table's PCS consumer.
//!
//! Public equality factors are tensor products of small native F256 tables.
//! This uses existing CFactor::Tab without changing the shared engine or APIs.
use crate::memstages::{ScProof, ShoutStage, ShoutStageProof, AUX_OHF};
use mfield::{tower256::F256 as F, K};
use mhash::{dom, Transcript};
use msumcheck::{CFactor, ChallengeSource};
use std::sync::Arc;

type Claim = (u32, Vec<F>, F);
type RomClaim = (Vec<F>, F);
#[derive(Clone)]
enum Kind {
    Public,
    Base(u32, Vec<F>),
    Derived,
    Rom,
}
#[derive(Clone)]
enum Public {
    Table(Arc<Vec<F>>),
    Delta,
    Bits,
    Constant(F),
}
#[derive(Clone)]
struct Factor {
    pos: Vec<usize>,
    kind: Kind,
    cf: CFactor,
    public: Option<Public>,
}
fn tab(src: Vec<F>, pos: Vec<usize>, kind: Kind) -> Factor {
    Factor {
        pos: pos.clone(),
        kind,
        cf: CFactor::Tab {
            src: Arc::new(src),
            pos,
        },
        public: None,
    }
}
fn derived(src: Option<Vec<F>>, pos: Vec<usize>) -> Factor {
    match src {
        Some(s) => tab(s, pos, Kind::Derived),
        None => Factor {
            pos,
            kind: Kind::Derived,
            cf: CFactor::cst(K::ZERO),
            public: None,
        },
    }
}
fn public_table(src: Vec<F>, pos: Vec<usize>) -> Factor {
    let src = Arc::new(src);
    Factor {
        pos: pos.clone(),
        kind: Kind::Public,
        cf: CFactor::Tab {
            src: src.clone(),
            pos,
        },
        public: Some(Public::Table(src)),
    }
}
fn constant(v: F) -> Factor {
    Factor {
        pos: vec![],
        kind: Kind::Public,
        cf: CFactor::Const { v },
        public: Some(Public::Constant(v)),
    }
}
fn delta(pos: Vec<usize>) -> Factor {
    Factor {
        pos: pos.clone(),
        kind: Kind::Public,
        cf: CFactor::sparse8(vec![0], pos),
        public: Some(Public::Delta),
    }
}
fn bits(pos: Vec<usize>) -> Factor {
    Factor {
        pos: pos.clone(),
        kind: Kind::Public,
        cf: CFactor::bits(pos),
        public: Some(Public::Bits),
    }
}
fn eq(point: &[F], positions: &[usize]) -> Vec<Factor> {
    assert_eq!(point.len(), positions.len());
    point
        .chunks(12)
        .zip(positions.chunks(12))
        .map(|(p, v)| public_table(mpoly::eq_table256(p), v.to_vec()))
        .collect()
}
fn product(prefix: &[Factor], suffix: Vec<Factor>) -> Vec<Factor> {
    prefix.iter().cloned().chain(suffix).collect()
}
fn base(src: Option<&[u8]>, pos: Vec<usize>, code: u32) -> Factor {
    Factor {
        pos: pos.clone(),
        kind: Kind::Base(code, vec![]),
        cf: match src {
            Some(s) => CFactor::tab8(s, pos),
            None => CFactor::cst(K::ZERO),
        },
        public: None,
    }
}
fn ohf(support: Option<&[u64]>, n: usize) -> Factor {
    Factor {
        pos: (0..n).collect(),
        kind: Kind::Base(AUX_OHF, vec![]),
        cf: CFactor::sparse8(support.unwrap_or(&[]).to_vec(), (0..n).collect()),
        public: None,
    }
}
fn point(n: usize, ts: &mut Transcript) -> Vec<F> {
    (0..n).map(|_| ts.challenge_field256(dom::SHOUT)).collect()
}
struct Bridge<'a> {
    ts: &'a mut Transcript,
    rho: Vec<F>,
}
impl ChallengeSource for Bridge<'_> {
    fn absorb_bytes(&mut self, d: u32, b: &[u8]) {
        self.ts.absorb_bytes(d, b)
    }
    fn challenge_field(&mut self, d: u32) -> K {
        self.ts.challenge_field(d)
    }
    fn challenge_field256(&mut self, d: u32) -> F {
        let r = self.ts.challenge_field256(d);
        self.rho.push(r);
        r
    }
}
fn public_eval(f: &Factor, rho: &[F]) -> F {
    let p: Vec<F> = f.pos.iter().map(|&i| rho[i]).collect();
    match f.public.as_ref().unwrap() {
        Public::Table(t) => {
            let mut t = (**t).clone();
            mpoly::mle_bind_all256(&mut t, &p);
            t[0]
        }
        Public::Delta => p.iter().fold(F::ONE, |a, &r| a * (F::ONE + r)),
        Public::Bits => p
            .iter()
            .enumerate()
            .fold(F::ZERO, |a, (i, &r)| a + F::from_k(K(1u128 << i)) * r),
        Public::Constant(c) => *c,
    }
}
struct Engine<'a> {
    input: Option<&'a ShoutStageProof>,
    output: Vec<ScProof>,
    claims: Vec<Claim>,
    rom: Vec<RomClaim>,
}
impl Engine<'_> {
    fn run(
        &mut self,
        products: Vec<Vec<Factor>>,
        n: usize,
        claim: F,
        ts: &mut Transcript,
    ) -> Result<(Vec<F>, Vec<F>), String> {
        let count: usize = products.iter().map(Vec::len).sum();
        let (proof, rho) = if let Some(input) = self.input {
            let proof = input
                .scs
                .get(self.output.len())
                .ok_or("missing Shout sumcheck")?
                .clone();
            if proof.finals.len() != count {
                return Err("Shout terminal shape".into());
            }
            let mut ds = vec![1usize; n];
            let mut fi = 0;
            let mut closing = F::ZERO;
            for prod in &products {
                let mut pd = vec![0usize; n];
                let mut v = F::ONE;
                for f in prod {
                    for &i in &f.pos {
                        pd[i] += 1;
                    }
                    v = v * proof.finals[fi];
                    fi += 1;
                }
                for i in 0..n {
                    ds[i] = ds[i].max(pd[i]);
                }
                closing = closing + v;
            }
            let rho = msumcheck::verify_sched(
                claim,
                &proof.rounds,
                &ds,
                closing,
                &mut Bridge { ts, rho: vec![] },
                dom::SHOUT,
            )
            .map_err(|e| format!("Shout H{}: {e:?}", self.output.len() + 1))?;
            let mut fi = 0;
            for prod in &products {
                for f in prod {
                    if matches!(f.kind, Kind::Public) && public_eval(f, &rho) != proof.finals[fi] {
                        return Err("Shout public terminal mismatch".into());
                    }
                    fi += 1;
                }
            }
            (proof, rho)
        } else {
            let mut bridge = Bridge { ts, rho: vec![] };
            let ps = products
                .iter()
                .map(|p| p.iter().map(|f| f.cf.clone()).collect())
                .collect();
            let (rounds, finals) = msumcheck::prove_compact(
                ps,
                n,
                &mut bridge,
                dom::SHOUT,
                msumcheck::engine_threads(),
            )
            .map_err(|e| format!("Shout prove: {e:?}"))?;
            (
                ScProof {
                    rounds,
                    finals: finals.into_iter().flatten().collect(),
                },
                bridge.rho,
            )
        };
        let mut fi = 0;
        for prod in &products {
            for f in prod {
                let mut p: Vec<F> = f.pos.iter().map(|&i| rho[i]).collect();
                match &f.kind {
                    Kind::Base(code, suffix) => {
                        p.extend_from_slice(suffix);
                        self.claims.push((*code, p, proof.finals[fi]));
                    }
                    Kind::Rom => self.rom.push((p, proof.finals[fi])),
                    _ => {}
                }
                fi += 1;
            }
        }
        let finals = proof.finals.clone();
        self.output.push(proof);
        Ok((rho, finals))
    }
}
struct Witness<'a> {
    fetch: &'a [u8],
    pc: &'a [u8],
    support: &'a [u64],
    rom: &'a [u8],
}
fn execute(
    st: &ShoutStage,
    w: Option<Witness<'_>>,
    fetch_code: u32,
    fa: usize,
    pc_code: u32,
    pa: usize,
    input: Option<&ShoutStageProof>,
    ts: &mut Transcript,
) -> Result<(ShoutStageProof, Vec<Claim>, Vec<RomClaim>), String> {
    let (lt, la, lw) = (st.lt, st.la, st.lw);
    if la > 128 || pa >= 8 {
        return Err("unsupported Shout address geometry".into());
    }
    if input.is_some_and(|p| p.scs.len() != 7) {
        return Err("Shout requires seven sumchecks including collision check".into());
    }
    let t = 1usize << lt;
    let rows = 1usize << la;
    let width = 1usize << lw;
    if let Some(w) = &w {
        if w.pc.len() != t * (1usize << pa)
            || w.fetch.len() != t * width
            || w.rom.len() < rows * width
        {
            return Err("Shout witness shape".into());
        }
        if w.support.windows(2).any(|p| p[0] >= p[1])
            || w.support.iter().any(|&i| i as usize >= t * rows)
        {
            return Err("Shout support must be sorted, distinct and in range".into());
        }
    }
    let gam = point(width, ts);
    let pf = w.as_ref().map(|w| {
        (0..t)
            .map(|u| {
                (0..la).fold(F::ZERO, |a, i| {
                    a + F::from_k(K(1u128 << i)) * F::from_k(K(w.pc[u + (i << lt)] as u128))
                })
            })
            .collect::<Vec<_>>()
    });
    let fy = w.as_ref().map(|w| {
        (0..t)
            .map(|u| {
                (0..width).fold(F::ZERO, |a, b| {
                    a + gam[b] * F::from_k(K(w.fetch[u + (b << lt)] as u128))
                })
            })
            .collect::<Vec<_>>()
    });
    let ry = w.as_ref().map(|w| {
        (0..rows)
            .map(|m| {
                (0..width).fold(F::ZERO, |a, b| {
                    a + gam[b] * F::from_k(K(w.rom[m + (b << la)] as u128))
                })
            })
            .collect::<Vec<_>>()
    });
    let mut e = Engine {
        input,
        output: vec![],
        claims: vec![],
        rom: vec![],
    };
    let oh = ohf(w.as_ref().map(|w| w.support), lt + la);
    // H1 retains inherited boolean-plus-parity expression. Bit-valuedness is
    // independently supplied by the shared bit PCS; exact-one additionally needs H7.
    let p = point(lt, ts);
    let q = eq(&p, &(0..lt).collect::<Vec<_>>());
    e.run(
        vec![
            product(&q, vec![oh.clone(), oh.clone()]),
            product(&q, vec![oh.clone()]),
            product(&q, vec![oh.clone()]),
            product(&q, vec![delta((lt..lt + la).collect())]),
        ],
        lt + la,
        F::ZERO,
        ts,
    )?;
    // H2: address encoding. Its derived PF terminal is the input to H3.
    let p = point(lt, ts);
    let q = eq(&p, &(0..lt).collect::<Vec<_>>());
    let (h2, fin) = e.run(
        vec![
            product(&q, vec![oh.clone(), bits((lt..lt + la).collect())]),
            product(
                &q,
                vec![
                    delta((lt..lt + la).collect()),
                    derived(pf, (0..lt).collect()),
                ],
            ),
        ],
        lt + la,
        F::ZERO,
        ts,
    )?;
    let pf_claim = *fin.last().unwrap();
    // H3: PF(rho_H2)=sum eq(rho_H2,u) Pc(u,i) 2^i. No free PF terminal.
    let q = eq(&h2[..lt], &(0..lt).collect::<Vec<_>>());
    let pcpos = (lt..lt + pa).chain(0..lt).collect();
    let mut pcbits = base(w.as_ref().map(|w| w.pc), pcpos, pc_code);
    if let Some(w) = &w {
        pcbits.cf = CFactor::tab8(w.pc, (0..lt + pa).collect());
    }
    let powers = (0..1usize << pa)
        .map(|i| F::from_k(K(1u128 << i)))
        .collect();
    e.run(
        vec![product(
            &q,
            vec![pcbits, public_table(powers, (lt..lt + pa).collect())],
        )],
        lt + pa,
        pf_claim,
        ts,
    )?;
    // H4: selected ROM row equals fetch. Both derived terminals are passed to H5/H6.
    let p = point(lt + la, ts);
    let q = eq(&p, &(0..lt + la).collect::<Vec<_>>());
    let qn = q.len();
    let (h4, fin) = e.run(
        vec![
            product(&q, vec![oh.clone(), derived(fy, (0..lt).collect())]),
            product(&q, vec![oh, derived(ry, (lt..lt + la).collect())]),
        ],
        lt + la,
        F::ZERO,
        ts,
    )?;
    let fy_claim = fin[qn + 1];
    let ry_claim = *fin.last().unwrap();
    // H5: source fetch bit table at exactly the H4 cycle point.
    let q = eq(&h4[..lt], &(0..lt).collect::<Vec<_>>());
    let fetchpos = (lt..lt + fa).chain(0..lt).collect();
    let mut fetch = base(w.as_ref().map(|w| w.fetch), fetchpos, fetch_code);
    if let Some(w) = &w {
        fetch.cf = CFactor::tab8(w.fetch, (0..lt + lw).collect());
    }
    e.run(
        vec![product(
            &q,
            vec![fetch, public_table(gam.clone(), (lt..lt + lw).collect())],
        )],
        lt + lw,
        fy_claim,
        ts,
    )?;
    // H6: source ROM bit table at exactly the H4 address point; claims still
    // go to the preprocessed cm_ROM opening, never the prover's witness commitment.
    let q = eq(&h4[lt..], &(0..la).collect::<Vec<_>>());
    let mut rom = base(
        w.as_ref().map(|w| &w.rom[..rows * width]),
        (0..la + lw).collect(),
        0,
    );
    rom.kind = Kind::Rom;
    e.run(
        vec![product(
            &q,
            vec![rom, public_table(gam, (la..la + lw).collect())],
        )],
        la + lw,
        ry_claim,
        ts,
    )?;
    // H7: paper §4.4, Delta-star = A(r,u)^3 + C(r) A(r',u).
    let (r, rp, c) = sample_collision(la, ts);
    let fold = |p: &[F]| {
        w.as_ref().map(|w| {
            let mut out = vec![F::ZERO; t];
            for &idx in w.support {
                let idx = idx as usize;
                out[idx & (t - 1)] = out[idx & (t - 1)] + mpoly::eq_eval256(p, (idx >> lt) as u64);
            }
            out
        })
    };
    let mut ar = derived(fold(&r), (0..lt).collect());
    ar.kind = Kind::Base(AUX_OHF, r);
    let mut arp = derived(fold(&rp), (0..lt).collect());
    arp.kind = Kind::Base(AUX_OHF, rp);
    let p = point(lt, ts);
    let q = eq(&p, &(0..lt).collect::<Vec<_>>());
    e.run(
        vec![
            product(&q, vec![ar.clone(), ar.clone(), ar]),
            product(&q, vec![constant(c), arp]),
        ],
        lt,
        F::ZERO,
        ts,
    )?;
    Ok((ShoutStageProof { scs: e.output }, e.claims, e.rom))
}
fn sample_collision(la: usize, ts: &mut Transcript) -> (Vec<F>, Vec<F>, F) {
    loop {
        let r = point(la, ts);
        let cs: Vec<F> = r.iter().map(|&r| F::ONE + r + r.square()).collect();
        if cs.iter().any(|&c| c == F::ZERO) {
            continue;
        }
        let rp = r
            .iter()
            .zip(&cs)
            .map(|(&r, &c)| r.square() * r * c.inv())
            .collect();
        let c = cs.into_iter().fold(F::ONE, |a, c| a * c);
        return (r, rp, c);
    }
}
/// Same public stage interface; full native F256 values and points reach PCS.
pub fn prove_shout(
    st: &ShoutStage,
    fetch_bits: &[u8],
    pc_bits: &[u8],
    ohf_sup: &[u64],
    rom_bits: &[u8],
    fetch_code: u32,
    fetch_alloc_vars: usize,
    pc_code: u32,
    pc_alloc_vars: usize,
    ts: &mut Transcript,
) -> Result<(ShoutStageProof, Vec<Claim>, Vec<RomClaim>), String> {
    execute(
        st,
        Some(Witness {
            fetch: fetch_bits,
            pc: pc_bits,
            support: ohf_sup,
            rom: rom_bits,
        }),
        fetch_code,
        fetch_alloc_vars,
        pc_code,
        pc_alloc_vars,
        None,
        ts,
    )
}
pub fn verify_shout(
    st: &ShoutStage,
    pc_alloc_vars: usize,
    fetch_alloc_vars: usize,
    pc_code: u32,
    fetch_code: u32,
    rom_log_len: usize,
    proof: &ShoutStageProof,
    ts: &mut Transcript,
) -> Result<(Vec<Claim>, Vec<RomClaim>), String> {
    if rom_log_len != 0 && rom_log_len < st.la + st.lw {
        return Err("ROM claim geometry".into());
    }
    let (_, claims, rom) = execute(
        st,
        None,
        fetch_code,
        fetch_alloc_vars,
        pc_code,
        pc_alloc_vars,
        Some(proof),
        ts,
    )?;
    Ok((claims, rom))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refined_collision_matches_pair_polynomial_over_all_small_rows() {
        let mut ts = Transcript::new("delta-star-independent-enumeration");
        let (r, rp, c) = sample_collision(3, &mut ts);
        assert!(
            r.iter().all(|r| r.hi != K::ZERO),
            "native F256 sampling required"
        );
        for mask in 0u32..256 {
            let a = (0..8)
                .filter(|&i| mask >> i & 1 == 1)
                .fold(F::ZERO, |s, i| s + mpoly::eq_eval256(&r, i));
            let ap = (0..8)
                .filter(|&i| mask >> i & 1 == 1)
                .fold(F::ZERO, |s, i| s + mpoly::eq_eval256(&rp, i));
            let mut pairs = F::ZERO;
            for i in 0..8 {
                for j in 0..8 {
                    if i != j && mask >> i & 1 == 1 && mask >> j & 1 == 1 {
                        pairs =
                            pairs + mpoly::eq_eval256(&r, i) * mpoly::eq_eval256(&r, j).square();
                    }
                }
            }
            assert_eq!(a.square() * a + c * ap, pairs, "mask{mask}");
            assert_eq!(
                pairs == F::ZERO,
                mask.count_ones() <= 1,
                "fixed native test point mask{mask}"
            );
        }
    }
    #[test]
    fn encoding_terminal_is_an_enforced_input_claim() {
        let p = vec![F { lo: K(7), hi: K(9) }];
        let prod = vec![product(
            &eq(&p, &[0]),
            vec![public_table(vec![F::ONE, F::ONE], vec![0])],
        )];
        let mut prover = Engine {
            input: None,
            output: vec![],
            claims: vec![],
            rom: vec![],
        };
        prover
            .run(
                prod.clone(),
                1,
                F::ONE,
                &mut Transcript::new("linked-encoding"),
            )
            .unwrap();
        let proof = ShoutStageProof { scs: prover.output };
        let mut honest = Engine {
            input: Some(&proof),
            output: vec![],
            claims: vec![],
            rom: vec![],
        };
        honest
            .run(
                prod.clone(),
                1,
                F::ONE,
                &mut Transcript::new("linked-encoding"),
            )
            .unwrap();
        let mut malicious = Engine {
            input: Some(&proof),
            output: vec![],
            claims: vec![],
            rom: vec![],
        };
        assert!(malicious
            .run(prod, 1, F::ZERO, &mut Transcript::new("linked-encoding"))
            .is_err());
    }
    #[test]
    fn native_public_tensor_chunks_match_full_eq() {
        let mut ts = Transcript::new("native-public-tensor-chunks");
        let p = point(25, &mut ts);
        let rho = point(25, &mut ts);
        let fs = eq(&p, &(0..25).collect::<Vec<_>>());
        assert_eq!(fs.len(), 3);
        let got = fs.iter().fold(F::ONE, |a, f| a * public_eval(f, &rho));
        let want = mpoly::eq_points256(&p, &rho);
        assert_eq!(got, want);
        assert_ne!(got.hi, K::ZERO);
    }
}
