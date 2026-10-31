//! Construction-3 discharge of uncommitted witness segments.
//!
//! Every request is an actual evaluation supplied by VS or another argument.
//! No value table of a virtual segment is put in G. The reductions below use
//! the shared F256, sum-check, transcript and final PCS. Existing independent
//! memory checks still establish address/selector premises.
use crate::wire::{put_field256, put_u32, SectionReader, Vk};
use marith::layout::{Layout, SegId};
use mfield::{tower256::F256 as F, K};
use mhash::{dom, Transcript};
use mpoly::{eq_eval256 as eqv, eq_points256 as eq, eq_table256, fold_table256};
use msumcheck::{CFactor, ChallengeSource, SumcheckBuilder, SumcheckVerifier};
use std::sync::Arc;

pub type Claim = (u32, Vec<F>, F); // component order: column, then cycle
pub type Opening = (Vec<F>, F);

pub fn is_virtual(code: u32) -> bool {
    matches!(
        SegId::from_code(code),
        Some(
            SegId::Pc
                | SegId::Fetch
                | SegId::Rs1v
                | SegId::Rs2v
                | SegId::Rdv
                | SegId::RamR
                | SegId::RamWa
                | SegId::RamWv
                | SegId::ShiftOut
                | SegId::StateIn
                | SegId::StateOut
        )
    )
}
fn bit(b: usize) -> F {
    F::from_k(K((b & 1) as u128))
}
fn bool_point(n: usize, x: usize) -> Vec<F> {
    (0..n).map(|i| bit(x >> i)).collect()
}
fn word(q: &[F], v: u128) -> F {
    (0..(1usize << q.len()).min(128))
        .filter(|&i| (v >> i) & 1 == 1)
        .fold(F::ZERO, |s, i| s + eqv(q, i as u64))
}
/// The exact multilinear extension of integer less-than, LSB first.
fn lt(x: &[F], y: &[F]) -> F {
    let (mut sum, mut prefix) = (F::ZERO, F::ONE);
    for i in (0..x.len()).rev() {
        sum = sum + prefix * y[i] * (F::ONE + x[i]);
        prefix = prefix * (F::ONE + x[i] + y[i]);
    }
    sum
}
fn tab(src: Vec<F>, pos: Vec<usize>) -> CFactor {
    CFactor::Tab {
        src: Arc::new(src),
        pos,
    }
}
fn eqtab(q: &[F], pos: Vec<usize>) -> CFactor {
    tab(eq_table256(q), pos)
}
fn pos(a: usize, b: usize) -> Vec<usize> {
    (a..b).collect()
}

#[derive(Clone, Debug)]
pub struct Reduction {
    pub rounds: Vec<Vec<F>>,
    pub values: Vec<F>,
}
#[derive(Clone, Debug, Default)]
pub struct ConsumerProof {
    pub reductions: Vec<Reduction>,
}
impl ConsumerProof {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::new();
        put_u32(&mut b, 1);
        put_u32(&mut b, self.reductions.len() as u32);
        for p in &self.reductions {
            put_u32(&mut b, p.rounds.len() as u32);
            for r in &p.rounds {
                put_u32(&mut b, r.len() as u32);
                for &v in r {
                    put_field256(&mut b, v);
                }
            }
            put_u32(&mut b, p.values.len() as u32);
            for &v in &p.values {
                put_field256(&mut b, v);
            }
        }
        b
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let mut r = SectionReader::new(bytes);
        let rd = |r: &mut SectionReader<'_>| r.u32().map(|n| n as usize).map_err(|e| e.to_string());
        if rd(&mut r)? != 1 {
            return Err("consumer version".into());
        }
        let count = rd(&mut r)?;
        if count > bytes.len() / 8 || count > 100_000 {
            return Err("consumer count".into());
        }
        let mut reductions = Vec::new();
        for _ in 0..count {
            let n = rd(&mut r)?;
            if n > 64 {
                return Err("consumer rounds".into());
            }
            let mut rounds = Vec::new();
            for _ in 0..n {
                let k = rd(&mut r)?;
                if !(2..=9).contains(&k) {
                    return Err("consumer degree".into());
                }
                rounds.push(r.fields256(k).map_err(|e| e.to_string())?);
            }
            let k = rd(&mut r)?;
            if k > 32 {
                return Err("consumer terminals".into());
            }
            reductions.push(Reduction {
                rounds,
                values: r.fields256(k).map_err(|e| e.to_string())?,
            });
        }
        if !r.done() {
            return Err("trailing consumer bytes".into());
        }
        Ok(Self { reductions })
    }
}
struct Recorder<'a> {
    ts: &'a mut Transcript,
    draws: Vec<F>,
}
impl ChallengeSource for Recorder<'_> {
    fn absorb_bytes(&mut self, d: u32, b: &[u8]) {
        self.ts.absorb_bytes(d, b);
    }
    fn challenge_field(&mut self, d: u32) -> K {
        self.ts.challenge_field(d)
    }
    fn challenge_field256(&mut self, d: u32) -> F {
        let r = self.ts.challenge_field256(d);
        self.draws.push(r);
        r
    }
}

pub struct Witness<'a> {
    pub bits: &'a mspartan::WitnessBits,
    pub regs: &'a mmem::twist::TwistTrace,
    pub ram: &'a mmem::twist::TwistTrace,
    pub rom: &'a [u8],
    pub ram0: &'a [u64],
    pub fetch_addresses: &'a [u64], // u | (address << log_t)
}
#[derive(Default)]
pub struct Discharged {
    pub direct: Vec<Claim>,
    pub rom: Vec<Opening>,
    pub ram0: Vec<Opening>,
}

struct Engine<'a, 'w> {
    ts: &'a mut Transcript,
    vk: &'a Vk,
    layout: Layout,
    n: usize,
    witness: Option<&'a Witness<'w>>,
    proof: ConsumerProof,
    cursor: usize,
    queue: Vec<Claim>,
    out: Discharged,
}
impl Engine<'_, '_> {
    fn frame(&mut self, label: &[u8], shape: &[u64], values: &[F]) {
        msumcheck::absorb_frame(
            self.ts,
            dom::MOSAIC,
            label,
            shape,
            self.cursor as u64,
            values,
        );
    }
    fn start(&mut self, c: &Claim) {
        let mut v = c.1.clone();
        v.push(c.2);
        self.frame(
            b"virtual-consumer-request-v1",
            &[c.0 as u64, self.n as u64, self.vk.log_rows_rom as u64],
            &v,
        );
    }
    fn receive(
        &mut self,
        generated: Option<Reduction>,
        degrees: &[usize],
        nv: usize,
    ) -> Result<(Vec<F>, Vec<F>), String> {
        let proving = self.witness.is_some();
        let p = if proving {
            generated.ok_or("missing consumer prover")?
        } else {
            self.proof
                .reductions
                .get(self.cursor)
                .ok_or("missing consumer reduction")?
                .clone()
        };
        if p.rounds.len() != degrees.len() || p.values.len() != nv {
            return Err("consumer proof shape".into());
        }
        // Provers draw through the recorder while constructing messages. Verifiers
        // replay the SAME framed rounds. The prover also checks the algebra below.
        let mut rho = Vec::new();
        if !proving {
            for (i, (rp, &degree)) in p.rounds.iter().zip(degrees).enumerate() {
                if rp.len() != degree + 1 {
                    return Err("consumer round degree".into());
                }
                msumcheck::absorb_round(self.ts, dom::MOSAIC, degrees.len(), i, degree, rp);
                rho.push(self.ts.challenge_field256(dom::MOSAIC));
            }
        }
        self.frame(
            b"virtual-consumer-terminals-v1",
            &[degrees.len() as u64, nv as u64],
            &p.values,
        );
        self.cursor += 1;
        if proving {
            self.proof.reductions.push(p.clone());
        }
        Ok((rho, p.values))
    }
    fn message(&mut self, value: Option<F>) -> Result<F, String> {
        let p = value.map(|v| Reduction {
            rounds: vec![],
            values: vec![v],
        });
        Ok(self.receive(p, &[], 1)?.1[0])
    }
    fn sc(
        &mut self,
        claim: F,
        degrees: &[usize],
        nv: usize,
        products: Option<Vec<Vec<CFactor>>>,
    ) -> Result<(Vec<F>, Vec<F>), String> {
        let mut draws = Vec::new();
        let generated = if let Some(products) = products {
            let mut rec = Recorder {
                ts: self.ts,
                draws: vec![],
            };
            let (rounds, values) = msumcheck::prove_compact(
                products,
                degrees.len(),
                &mut rec,
                dom::MOSAIC,
                crate::fill_threads(),
            )
            .map_err(|e| e.to_string())?;
            draws = rec.draws;
            Some(Reduction {
                rounds,
                values: values.into_iter().flatten().collect(),
            })
        } else {
            None
        };
        let (mut rho, values) = self.receive(generated, degrees, nv)?;
        if self.witness.is_some() {
            rho = draws;
        }
        self.check_rounds(claim, degrees, &rho)?;
        Ok((rho, values))
    }
    fn check_rounds(&self, claim: F, degrees: &[usize], rho: &[F]) -> Result<(), String> {
        let p = &self.proof.reductions[self.cursor - 1];
        let mut check = SumcheckVerifier::new(claim, degrees.len());
        for ((rp, &d), &r) in p.rounds.iter().zip(degrees).zip(rho) {
            check
                .verify_sum(rp, d)
                .map_err(|e| format!("virtual consumer: {e}"))?;
            check.fold(rp, r);
        }
        Ok(())
    }
    fn final_check(&self, claim: F, degrees: &[usize], rho: &[F], value: F) -> Result<(), String> {
        let p = &self.proof.reductions[self.cursor - 1];
        let mut check = SumcheckVerifier::new(claim, degrees.len());
        for ((rp, &d), &r) in p.rounds.iter().zip(degrees).zip(rho) {
            check.verify_sum(rp, d).map_err(|e| e.to_string())?;
            check.fold(rp, r);
        }
        check
            .final_check(value)
            .map_err(|e| format!("virtual consumer terminal: {e}"))
    }
    fn push(&mut self, code: u32, p: Vec<F>, v: F) {
        self.queue.push((code, p, v));
    }
    fn segment_table(&self, id: SegId, q: &[F]) -> Vec<F> {
        let w = self.witness.unwrap();
        let seg = self.layout.segs.iter().find(|s| s.id == id).unwrap();
        let ew = eq_table256(q);
        (0..1usize << self.n)
            .map(|j| {
                (0..ew.len())
                    .filter(|&c| w.bits.bit_padded(j, seg.base as usize + c) != 0)
                    .fold(F::ZERO, |s, c| s + ew[c])
            })
            .collect()
    }
    fn column(&self, id: SegId, k: usize, row: &[F]) -> Claim {
        let base = self.layout.col_base(id) + k as u64;
        let sc = self
            .layout
            .seg_subcubes()
            .into_iter()
            .find(|sc| sc.id == Some(id) && base >= sc.start && base < sc.start + (1 << sc.log_len))
            .unwrap();
        let mut p = bool_point(sc.log_len as usize, (base - sc.start) as usize);
        p.extend_from_slice(row);
        (id.code(), p, F::ZERO)
    }
    fn state(&mut self, c: &Claim, id: SegId) -> Result<(), String> {
        let k = c.1.len() - self.n;
        let (q, rj) = c.1.split_at(k);
        let initial = word(q, self.vk.entry_micro_pc as u128);
        let target = c.2 + initial;
        let products = self.witness.map(|_| {
            let inc = self.segment_table(SegId::IncState, q);
            let g = (0..1usize << self.n)
                .map(|j| {
                    let b = bool_point(self.n, j);
                    lt(&b, rj)
                        + if id == SegId::StateOut {
                            eq(&b, rj)
                        } else {
                            F::ZERO
                        }
                })
                .collect();
            vec![vec![tab(inc, pos(0, self.n)), tab(g, pos(0, self.n))]]
        });
        let degrees = vec![2; self.n];
        let (rho, v) = self.sc(target, &degrees, 2, products)?;
        let g = lt(&rho, rj)
            + if id == SegId::StateOut {
                eq(&rho, rj)
            } else {
                F::ZERO
            };
        self.final_check(target, &degrees, &rho, v[0] * g)?;
        if v[1] != g {
            return Err("consumer state public kernel".into());
        }
        self.push(SegId::IncState.code(), [q.to_vec(), rho].concat(), v[0]);
        Ok(())
    }
    fn bytecode(&mut self, c: &Claim, id: SegId) -> Result<(), String> {
        let k = c.1.len() - self.n;
        let (q, rj) = c.1.split_at(k);
        let a = self.vk.log_rows_rom as usize;
        let products = self.witness.map(|w| {
            let value: Vec<F> = (0..1usize << a)
                .map(|m| {
                    if id == SegId::Pc {
                        word(q, m as u128)
                    } else {
                        (0..1usize << k)
                            .filter(|&b| w.rom.get(m + (b << a)).copied().unwrap_or(0) != 0)
                            .fold(F::ZERO, |s, b| s + eqv(q, b as u64))
                    }
                })
                .collect();
            vec![vec![
                eqtab(rj, pos(0, self.n)),
                CFactor::sparse8(w.fetch_addresses.to_vec(), pos(0, self.n + a)),
                tab(value, pos(self.n, self.n + a)),
            ]]
        });
        let degrees = vec![2; self.n + a];
        let (rho, v) = self.sc(c.2, &degrees, 3, products)?;
        let ej = eq(rj, &rho[..self.n]);
        if v[0] != ej {
            return Err("consumer bytecode row weight".into());
        }
        self.final_check(c.2, &degrees, &rho, ej * v[1] * v[2])?;
        self.push(crate::memstages::AUX_OHF, rho.clone(), v[1]);
        if id == SegId::Pc {
            // Address bits are a public linear polynomial; padding columns are zero.
            let expected = (0..a).fold(F::ZERO, |s, b| s + eqv(q, b as u64) * rho[self.n + b]);
            if v[2] != expected {
                return Err("consumer pc address".into());
            }
        } else {
            self.out
                .rom
                .push(([rho[self.n..].to_vec(), q.to_vec()].concat(), v[2]));
        }
        Ok(())
    }
}

// Sparse read selection. In an address round all still-Boolean suffixes are
// Kronecker deltas. A prefix map keyed by that suffix holds the TWO affine
// coefficients of history. This computes the actual multilinear sum, including
// mixed (non-Boolean) round values; it never substitutes a witness at verify.
fn select_prove(
    ts: &mut Transcript,
    trace: &mmem::twist::TwistTrace,
    seq: usize,
    d: usize,
    q: &[F],
    rj: &[F],
    initial: &[(usize, F)],
) -> Result<(Reduction, Vec<F>), String> {
    let a = trace.a;
    let n = trace.n;
    let w = a / d;
    let t = 1usize << n;
    let addrs = if seq < trace.read_addrs.len() {
        &trace.read_addrs[seq]
    } else {
        &trace.write_addrs
    };
    let write = seq == trace.read_addrs.len();
    let eqj = eq_table256(rj);
    let inc: Vec<F> = trace.incs.iter().map(|&v| word(q, v as u128)).collect();
    let mut rho = Vec::new();
    let mut rounds = Vec::new();
    for v in 0..a {
        let mut history: std::collections::HashMap<usize, [F; 2]> =
            std::collections::HashMap::new();
        for &(addr, value) in initial {
            let entry = history.entry(addr >> (v + 1)).or_insert([F::ZERO; 2]);
            let b = (addr >> v) & 1;
            entry[b] = entry[b] + eqv(&rho, addr as u64) * value;
        }
        let mut coeff = [F::ZERO; 3];
        for j in 0..t {
            let e = history
                .get(&(addrs[j] >> (v + 1)))
                .copied()
                .unwrap_or([F::ZERO; 2]);
            let h0 = e[0] + if write { inc[j] } else { F::ZERO };
            let h1 = e[0] + e[1];
            let s = eqj[j] * eqv(&rho, addrs[j] as u64);
            let c0 = s * (F::ONE + bit(addrs[j] >> v));
            let c1 = s;
            coeff[0] = coeff[0] + c0 * h0;
            coeff[1] = coeff[1] + c0 * h1 + c1 * h0;
            coeff[2] = coeff[2] + c1 * h1;
            let addr = trace.write_addrs[j];
            let entry = history.entry(addr >> (v + 1)).or_insert([F::ZERO; 2]);
            let b = (addr >> v) & 1;
            entry[b] = entry[b] + eqv(&rho, addr as u64) * inc[j];
        }
        msumcheck::absorb_round(ts, dom::MOSAIC, a + n, v, 2, &coeff);
        rho.push(ts.challenge_field256(dom::MOSAIC));
        rounds.push(coeff.to_vec());
    }
    let rk = rho.clone();
    let mut history = initial
        .iter()
        .fold(F::ZERO, |s, &(addr, v)| s + eqv(&rk, addr as u64) * v);
    let mut h = Vec::with_capacity(t);
    for j in 0..t {
        h.push(history + if write { inc[j] } else { F::ZERO });
        history = history + eqv(&rk, trace.write_addrs[j] as u64) * inc[j];
    }
    let mut factors = vec![eqj];
    for i in 0..d {
        factors.push(
            addrs
                .iter()
                .map(|&addr| {
                    eqv(
                        &rk[i * w..(i + 1) * w],
                        ((addr >> (i * w)) & ((1 << w) - 1)) as u64,
                    )
                })
                .collect(),
        );
    }
    factors.push(h);
    let mut b = SumcheckBuilder::new256(vec![factors]);
    for v in 0..n {
        let coeff = b.round_polynomial();
        msumcheck::absorb_round(ts, dom::MOSAIC, a + n, a + v, d + 2, &coeff);
        let r = ts.challenge_field256(dom::MOSAIC);
        b.bind(r);
        rho.push(r);
        rounds.push(coeff);
    }
    Ok((
        Reduction {
            rounds,
            values: b.finish().remove(0),
        },
        rho,
    ))
}

impl Engine<'_, '_> {
    fn memory(&mut self, c: &Claim, id: SegId) -> Result<(), String> {
        let (q, rj) = c.1.split_at(6);
        let regs = matches!(id, SegId::Rs1v | SegId::Rs2v | SegId::Rdv);
        let (a, d, seq, base, inc_code) = if regs {
            (
                6,
                2,
                match id {
                    SegId::Rs1v => 0,
                    SegId::Rs2v => 1,
                    _ => 2,
                },
                crate::memwire::AUX_OH_RS1,
                crate::memwire::AUX_INC_REGS,
            )
        } else {
            (
                27,
                3,
                if id == SegId::RamR { 0 } else { 1 },
                crate::memwire::AUX_OH_RAMR,
                crate::memwire::AUX_INC_RAM,
            )
        };
        let w = a / d;
        let write = seq == if regs { 2 } else { 1 };
        let mut draws = Vec::new();
        let generated = if let Some(wit) = self.witness {
            let trace = if regs { wit.regs } else { wit.ram };
            let init = if regs {
                vec![(
                    mmem::twist::REG_SP_INDEX,
                    word(q, mmem::twist::REG_SP_WORD as u128),
                )]
            } else {
                wit.ram0
                    .iter()
                    .enumerate()
                    .filter(|(_, v)| **v != 0)
                    .map(|(i, &v)| (i, word(q, v as u128)))
                    .collect()
            };
            let (p, r) = select_prove(self.ts, trace, seq, d, q, rj, &init)?;
            draws = r;
            Some(p)
        } else {
            None
        };
        let degrees = [vec![2; a], vec![d + 2; self.n]].concat();
        let (mut rho, v) = self.receive(generated, &degrees, d + 2)?;
        if self.witness.is_some() {
            rho = draws;
        }
        let ej = eq(rj, &rho[a..]);
        if v[0] != ej {
            return Err("consumer memory row weight".into());
        }
        let final_value = v[1..1 + d].iter().fold(ej, |s, &v| s * v) * v[d + 1];
        self.final_check(c.2, &degrees, &rho, final_value)?;
        for i in 0..d {
            self.push(
                base + (seq * d + i) as u32,
                [rho[i * w..(i + 1) * w].to_vec(), rho[a..].to_vec()].concat(),
                v[1 + i],
            );
        }
        let (rk, rtime) = rho.split_at(a);
        let mut value = v[d + 1];
        if write {
            let iv = self.witness.map(|wit| {
                let trace = if regs { wit.regs } else { wit.ram };
                let inc: Vec<F> = trace.incs.iter().map(|&v| word(q, v as u128)).collect();
                fold_table256(&inc, rtime)
            });
            let iv = self.message(iv)?;
            value = value + iv;
            self.push(inc_code, [q.to_vec(), rtime.to_vec()].concat(), iv);
        }
        let m0 = if regs {
            eqv(rk, mmem::twist::REG_SP_INDEX as u64) * word(q, mmem::twist::REG_SP_WORD as u128)
        } else {
            let lw = (self.vk.log_words_ram as usize).min(a);
            let val = self.witness.map(|wit| {
                wit.ram0.iter().enumerate().fold(F::ZERO, |s, (i, &v)| {
                    s + eqv(&rk[..lw], i as u64) * word(q, v as u128)
                })
            });
            let val = self.message(val)?;
            self.out
                .ram0
                .push(([q.to_vec(), rk[..lw].to_vec()].concat(), val));
            rk[lw..].iter().fold(val, |s, &r| s * (F::ONE + r))
        };
        let target = value + m0;
        // Sum over addresses factors EXACTLY: sum_k eq(rk,k) product_i
        // wa_i(k_i,j) = product_i wa_i(rk_i,j). No history commitment.
        let products = self.witness.map(|wit| {
            let trace = if regs { wit.regs } else { wit.ram };
            let mut fs = Vec::new();
            for i in 0..d {
                fs.push(tab(
                    trace
                        .write_addrs
                        .iter()
                        .map(|&addr| {
                            eqv(
                                &rk[i * w..(i + 1) * w],
                                ((addr >> (i * w)) & ((1 << w) - 1)) as u64,
                            )
                        })
                        .collect(),
                    pos(0, self.n),
                ));
            }
            fs.push(tab(
                (0..1usize << self.n)
                    .map(|j| lt(&bool_point(self.n, j), rtime))
                    .collect(),
                pos(0, self.n),
            ));
            fs.push(tab(
                trace.incs.iter().map(|&v| word(q, v as u128)).collect(),
                pos(0, self.n),
            ));
            vec![fs]
        });
        let deg = vec![d + 2; self.n];
        let (rho2, v2) = self.sc(target, &deg, d + 2, products)?;
        let g = lt(&rho2, rtime);
        if v2[d] != g {
            return Err("consumer memory prefix kernel".into());
        }
        self.final_check(
            target,
            &deg,
            &rho2,
            v2[..d].iter().fold(g * v2[d + 1], |s, &v| s * v),
        )?;
        for i in 0..d {
            self.push(
                base + ((if regs { 2 } else { 1 }) * d + i) as u32,
                [rk[i * w..(i + 1) * w].to_vec(), rho2.clone()].concat(),
                v2[i],
            );
        }
        self.push(inc_code, [q.to_vec(), rho2].concat(), v2[d + 1]);
        Ok(())
    }
    fn messages(&mut self, values: Option<Vec<F>>, count: usize) -> Result<Vec<F>, String> {
        Ok(self
            .receive(
                values.map(|values| Reduction {
                    rounds: vec![],
                    values,
                }),
                &[],
                count,
            )?
            .1)
    }
    fn shift(&mut self, c: &Claim) -> Result<(), String> {
        let (q, rj) = c.1.split_at(6);
        let n = self.n;
        let a = self.vk.log_rows_rom as usize;
        // R is the public wired routing tensor, already contracted at output q.
        let mut route = vec![F::ZERO; 1 << 14];
        for kind in 1..=4 {
            for m in 0..64 {
                let (lo, hi) = crate::memwire_stages::lanes_pub(kind, m);
                for o in 0..64 {
                    let u = crate::memwire_stages::route_pub(kind, m, o);
                    if u < 64 {
                        let index = lo | (hi << 4) | (u << 8);
                        route[index] = route[index] + eqv(q, o as u64);
                    }
                }
            }
        }
        let products = self.witness.map(|wit| {
            let rs = self.layout.col_base(SegId::Rs1v) as usize;
            let fetch = self.layout.col_base(SegId::Fetch) as usize;
            let bits = |base: usize, width: usize| -> Vec<u8> {
                (0..1usize << n)
                    .flat_map(|j| (0..width).map(move |i| wit.bits.bit_padded(j, base + i)))
                    .collect()
            };
            vec![vec![
                eqtab(rj, pos(14, 14 + n)),
                CFactor::tab8(&bits(rs, 64), pos(8, 14 + n)),
                CFactor::tab8(
                    &bits(fetch + 98 + 2 * a, 16),
                    [pos(0, 4), pos(14, 14 + n)].concat(),
                ),
                CFactor::tab8(
                    &bits(fetch + 114 + 2 * a, 16),
                    [pos(4, 8), pos(14, 14 + n)].concat(),
                ),
                tab(route.clone(), pos(0, 14)),
            ]]
        });
        let degrees = [vec![2; 14], vec![4; n]].concat();
        let (rho, v) = self.sc(c.2, &degrees, 5, products)?;
        let ej = eq(rj, &rho[14..]);
        let r = fold_table256(&route, &rho[..14]);
        if v[0] != ej || v[4] != r {
            return Err("consumer shift public factor".into());
        }
        self.final_check(c.2, &degrees, &rho, ej * v[1] * v[2] * v[3] * r)?;
        self.push(
            SegId::Rs1v.code(),
            [rho[8..14].to_vec(), rho[14..].to_vec()].concat(),
            v[1],
        );
        let lanes = self.witness.map(|_| {
            (0..32)
                .map(|i| {
                    let offset = 98 + 2 * a + i;
                    let col = self.column(SegId::Fetch, offset, &rho[14..]);
                    let column =
                        (0..1usize << n)
                            .map(|j| {
                                bit(self.witness.unwrap().bits.bit_padded(
                                    j,
                                    self.layout.col_base(SegId::Fetch) as usize + offset,
                                ) as usize)
                            })
                            .collect::<Vec<_>>();
                    let _ = col;
                    fold_table256(&column, &rho[14..])
                })
                .collect()
        });
        let lanes = self.messages(lanes, 32)?;
        for group in 0..2 {
            let compressed = (0..16).fold(F::ZERO, |s, i| {
                s + eqv(&rho[group * 4..group * 4 + 4], i as u64) * lanes[group * 16 + i]
            });
            if compressed != v[2 + group] {
                return Err("consumer shift selector decomposition".into());
            }
        }
        for (i, &v) in lanes.iter().enumerate() {
            let mut cl = self.column(SegId::Fetch, 98 + 2 * a + i, &rho[14..]);
            cl.2 = v;
            self.queue.push(cl);
        }
        Ok(())
    }
    fn write_address(&mut self, c: &Claim) -> Result<(), String> {
        let k = c.1.len() - self.n;
        let (q, rj) = c.1.split_at(k);
        let n = self.n;
        // RamWa is the ALIGNED byte address: its low three bits are zero.
        // The separate direct LowBits segment carries the subword offset.
        let values = self.witness.map(|wit| {
            let ew = eq_table256(rj);
            let mut sums = vec![F::ZERO; 3];
            for j in 0..1usize << n {
                let addr = wit.ram.write_addrs[j];
                for chunk in 0..3 {
                    for b in 0..9 {
                        sums[chunk] = sums[chunk]
                            + ew[j]
                                * eqv(q, (3 + chunk * 9 + b) as u64)
                                * bit(addr >> (chunk * 9 + b));
                    }
                }
            }
            sums
        });
        let values = self.messages(values, 3)?;
        if values.iter().copied().fold(F::ZERO, |s, v| s + v) != c.2 {
            return Err("consumer RAM address split".into());
        }
        for chunk in 0..3 {
            let public = (0..512)
                .map(|m| {
                    (0..9).fold(F::ZERO, |s, b| {
                        s + eqv(q, (3 + chunk * 9 + b) as u64) * bit(m >> b)
                    })
                })
                .collect::<Vec<_>>();
            let products = self.witness.map(|wit| {
                let support = wit
                    .ram
                    .write_addrs
                    .iter()
                    .enumerate()
                    .map(|(j, &addr)| (j | (((addr >> (chunk * 9)) & 511) << n)) as u64)
                    .collect();
                vec![vec![
                    eqtab(rj, pos(0, n)),
                    CFactor::sparse8(support, pos(0, n + 9)),
                    tab(public.clone(), pos(n, n + 9)),
                ]]
            });
            let degrees = vec![2; n + 9];
            let (rho, v) = self.sc(values[chunk], &degrees, 3, products)?;
            let ej = eq(rj, &rho[..n]);
            let pubv = fold_table256(&public, &rho[n..]);
            if v[0] != ej || v[2] != pubv {
                return Err("consumer address public factor".into());
            }
            self.final_check(values[chunk], &degrees, &rho, ej * v[1] * pubv)?;
            self.push(
                crate::memwire::AUX_OH_RAMW + chunk as u32,
                [rho[n..].to_vec(), rho[..n].to_vec()].concat(),
                v[1],
            );
        }
        Ok(())
    }
    fn run(&mut self) -> Result<(), String> {
        let mut index = 0;
        while index < self.queue.len() {
            if index > 100_000 {
                return Err("consumer claim expansion".into());
            }
            let c = self.queue[index].clone();
            index += 1;
            if !is_virtual(c.0) {
                self.out.direct.push(c);
                continue;
            }
            let id = SegId::from_code(c.0).ok_or("consumer segment id")?;
            let spec = self.layout.segs.iter().find(|s| s.id == id).unwrap();
            if c.1.len() != self.n + spec.alloc.trailing_zeros() as usize {
                return Err("consumer point shape".into());
            }
            self.start(&c);
            match id {
                SegId::StateIn | SegId::StateOut => self.state(&c, id)?,
                SegId::Pc | SegId::Fetch => self.bytecode(&c, id)?,
                SegId::Rs1v | SegId::Rs2v | SegId::Rdv | SegId::RamR | SegId::RamWv => {
                    self.memory(&c, id)?
                }
                SegId::ShiftOut => self.shift(&c)?,
                SegId::RamWa => self.write_address(&c)?,
                _ => return Err("unowned virtual segment".into()),
            }
        }
        if self.cursor != self.proof.reductions.len() {
            return Err("unused consumer reductions".into());
        }
        Ok(())
    }
}
fn requests(
    log_t: u32,
    vs: &[mpoly::VirtualClaim],
    stages: &[Claim],
) -> Result<Vec<Claim>, String> {
    let n = log_t as usize;
    let mut out = Vec::new();
    for c in vs {
        let code = match c.poly {
            mpoly::PolyId::Segment(code) => code,
            _ => return Err("consumer VS id".into()),
        };
        if c.point.len() < n {
            return Err("consumer VS point".into());
        }
        if is_virtual(code) {
            out.push((
                code,
                [c.point[n..].to_vec(), c.point[..n].to_vec()].concat(),
                c.value,
            ));
        }
    }
    out.extend_from_slice(stages);
    Ok(out)
}
pub fn direct_vs(vs: &[mpoly::VirtualClaim]) -> Vec<mpoly::VirtualClaim> {
    vs.iter()
        .filter(|c| matches!(c.poly,mpoly::PolyId::Segment(code) if !is_virtual(code)))
        .cloned()
        .collect()
}
pub fn prove(
    ts: &mut Transcript,
    vk: &Vk,
    log_t: u32,
    witness: &Witness<'_>,
    vs: &[mpoly::VirtualClaim],
    stages: &[Claim],
) -> Result<(ConsumerProof, Discharged), String> {
    let mut engine = Engine {
        ts,
        vk,
        layout: Layout::new(vk.log_rows_rom, 30, log_t),
        n: log_t as usize,
        witness: Some(witness),
        proof: ConsumerProof::default(),
        cursor: 0,
        queue: requests(log_t, vs, stages)?,
        out: Discharged::default(),
    };
    engine.run()?;
    Ok((engine.proof, engine.out))
}
pub fn verify(
    ts: &mut Transcript,
    vk: &Vk,
    log_t: u32,
    proof: ConsumerProof,
    vs: &[mpoly::VirtualClaim],
    stages: &[Claim],
) -> Result<Discharged, String> {
    let mut engine = Engine {
        ts,
        vk,
        layout: Layout::new(vk.log_rows_rom, 30, log_t),
        n: log_t as usize,
        witness: None,
        proof,
        cursor: 0,
        queue: requests(log_t, vs, stages)?,
        out: Discharged::default(),
    };
    engine.run()?;
    Ok(engine.out)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(
        name: &str,
    ) -> (
        crate::protocol3::VsSystem,
        Vec<mvm::micro::StepRecord>,
        Vec<u8>,
        Vk,
        crate::memwire::MemWitness,
        Vec<u8>,
        Vec<u64>,
    ) {
        let p = mvm::elf::load(
            &std::fs::read(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join(format!("../../guests/{name}.elf")),
            )
            .unwrap(),
        )
        .unwrap();
        let ex = mvm::virt::expand(&p).unwrap();
        let input = [0; 32];
        let (records, out) = crate::protocol3::run_guest_with_end(&p, &ex, input, 8192).unwrap();
        let sys = crate::protocol3::build_vs_with_records(&p, &records, &input).unwrap();
        let mut mem = crate::memwire::build_mem_witness(&records, sys.log_t);
        let words = crate::preprocess::ram0_word_list(&p).unwrap();
        crate::memwire::attach_ram0(&mut mem, &words, words.len().trailing_zeros() as usize);
        let vk = crate::preprocess::preprocess(&p).unwrap().vk;
        let rom = crate::memstages::rom_bit_table(&mvm::rom::Rom::build(&ex));
        let address = records
            .iter()
            .enumerate()
            .map(|(j, r)| (j | ((r.micro_pc as usize) << sys.log_t)) as u64)
            .collect();
        (sys, records, out, vk, mem, rom, address)
    }
    #[test]
    fn virtual_bits_absent_and_virtual_openings_refused() {
        let (a, n) = (6, 3);
        let layout = Layout::new(a, 30, n);
        let mut rows = vec![vec![0u8; layout.total_cols() as usize]; 1 << n];
        let (ml, codes, _) = crate::pcs::mosaic_layout_for(a, n, &[]).unwrap();
        assert!(codes.iter().all(|&code| !is_virtual(code)));
        let pack = |rows: &Vec<Vec<u8>>| {
            crate::pcs::build_g_direct(
                &mspartan::WitnessBits::from_bits(rows, layout.total_cols() as usize),
                a,
                n,
                vec![],
                &ml,
            )
            .unwrap()
            .0
        };
        let original = pack(&rows);
        for seg in &layout.segs {
            if is_virtual(seg.id.code()) {
                for row in &mut rows {
                    for c in seg.base as usize..(seg.base + seg.alloc as u64) as usize {
                        row[c] ^= 1;
                    }
                }
            }
        }
        assert_eq!(
            pack(&rows),
            original,
            "no committed position depends on virtual segment bits"
        );
        rows[0][layout.col_base(SegId::Alu) as usize] ^= 1;
        assert_ne!(pack(&rows), original, "direct-bit negative control");
        let c = mpoly::VirtualClaim {
            poly: mpoly::PolyId::Segment(SegId::StateIn.code()),
            point: vec![F::ZERO; 9],
            value: F::ZERO,
        };
        assert!(
            crate::pcs::vs_claims_to_components(&[SegId::StateIn.code()], &[9], n, &[c]).is_err()
        );
        println!(
            "VIRTUAL_COMPONENTS_IN_G=0 VIRTUAL_BITS_CHANGED_G=false DIRECT_BIT_CHANGED_G=true"
        );
    }
    #[test]
    fn actual_vs_consumers_and_committed_oracles() {
        let (sys, _records, _out, vk, mem, rom, address) = fixture("hot-cell-increment");
        let mut p = Transcript::new("actual-consumer-test");
        let (vs, _) = crate::protocol3::prove_vs(&sys, &[0; 32], &mut p).unwrap();
        let mut v = Transcript::new("actual-consumer-test");
        let claims =
            crate::protocol3::verify_vs(sys.a_rom, sys.log_t, &[0; 32], &vs, &mut v).unwrap();
        let words = mem.ram_words.clone();
        let witness = Witness {
            bits: &sys.w_rows,
            regs: &mem.regs,
            ram: &mem.ram,
            rom: &rom,
            ram0: &words,
            fetch_addresses: &address,
        };
        let (proof, opened) = prove(&mut p, &vk, sys.log_t, &witness, &claims, &[]).unwrap();
        let bytes = proof.to_bytes();
        let parsed = ConsumerProof::from_bytes(&bytes).unwrap();
        assert_eq!(bytes, parsed.to_bytes());
        let check = verify(&mut v, &vk, sys.log_t, parsed, &claims, &[]).unwrap();
        assert_eq!(opened.direct, check.direct);
        assert_eq!(opened.rom, check.rom);
        assert_eq!(opened.ram0, check.ram0);
        assert!(check.direct.iter().all(|c| !is_virtual(c.0)));
        // A separate truth oracle reads the actual component bytes. The verifier
        // above had no witness; these are test-only evaluations of its outputs.
        let mut extra = Vec::new();
        for (trace, regs, base, inc, d) in [
            (
                &mem.regs,
                true,
                crate::memwire::AUX_OH_RS1,
                crate::memwire::AUX_INC_REGS,
                2,
            ),
            (
                &mem.ram,
                false,
                crate::memwire::AUX_OH_RAMR,
                crate::memwire::AUX_INC_RAM,
                3,
            ),
        ] {
            let params = crate::memwire::TwistStageParams {
                a: trace.a,
                d,
                n: trace.n,
                p: trace.read_addrs.len(),
                log_words: 0,
                regs,
                inc_code: inc,
                prior_row_low: false,
            };
            let _ = base;
            extra.extend(
                crate::memwire::build_twist_aux(trace, &params)
                    .into_iter()
                    .map(|(code, b)| (code, crate::pcs::ExtraTab::Packed(b))),
            );
        }
        extra.push((
            crate::memstages::AUX_OHF,
            crate::pcs::ExtraTab::Ohf {
                sup: address.clone(),
                log_len: sys.log_t as usize + sys.a_rom as usize,
            },
        ));
        let rows = (0..sys.w_rows.rows())
            .map(|j| {
                (0..sys.w_rows.w_vars())
                    .map(|c| sys.w_rows.bit(j, c))
                    .collect()
            })
            .collect::<Vec<Vec<u8>>>();
        let (tables, codes) = crate::pcs::g_components(&rows, sys.a_rom, sys.log_t, extra).unwrap();
        for (code, pt, value) in &check.direct {
            let i = codes
                .iter()
                .zip(&tables)
                .position(|(&id, tab)| id == *code && tab.len() == 1usize << pt.len())
                .expect("oracle component");
            let truth = tables[i].iter().map(|&b| K(b as u128)).collect::<Vec<_>>();
            assert_eq!(
                mpoly::mle_eval256(&truth, pt),
                *value,
                "consumer emitted false component {code}"
            );
        }
        for (point, value) in &check.rom {
            let mut pt = point.clone();
            pt.resize(rom.len().trailing_zeros() as usize, F::ZERO);
            assert_eq!(
                mpoly::mle_eval256(&rom.iter().map(|&b| K(b as u128)).collect::<Vec<_>>(), &pt),
                *value
            );
        }
        assert!(ConsumerProof::from_bytes(&[bytes.clone(), vec![0]].concat()).is_err());
        let mut corrupt = proof.clone();
        corrupt.reductions[0].rounds[0][1] = corrupt.reductions[0].rounds[0][1] + F::ONE;
        let mut ts = Transcript::new("actual-consumer-test");
        crate::protocol3::verify_vs(sys.a_rom, sys.log_t, &[0; 32], &vs, &mut ts).unwrap();
        assert!(verify(&mut ts, &vk, sys.log_t, corrupt, &claims, &[]).is_err());
        let mut coordinated = proof.clone();
        let last = coordinated.reductions.last_mut().unwrap();
        assert_eq!(last.values.len(), 3);
        let product = last.values[1] * last.values[2];
        let scale = F { lo: K(7), hi: K(9) };
        last.values[1] = last.values[1] * scale;
        last.values[2] = last.values[2] * scale.inv();
        assert_eq!(last.values[1] * last.values[2], product);
        let mut ts = Transcript::new("actual-consumer-test");
        crate::protocol3::verify_vs(sys.a_rom, sys.log_t, &[0; 32], &vs, &mut ts).unwrap();
        let forged = verify(&mut ts, &vk, sys.log_t, coordinated, &claims, &[]).unwrap();
        assert!(
            forged.direct.iter().any(|(code, pt, value)| {
                let i = codes
                    .iter()
                    .zip(&tables)
                    .position(|(&id, tab)| id == *code && tab.len() == 1usize << pt.len())
                    .unwrap();
                mpoly::mle_eval256(
                    &tables[i].iter().map(|&b| K(b as u128)).collect::<Vec<_>>(),
                    pt,
                ) != *value
            }),
            "product-preserving malicious factors must leave false PCS obligations"
        );
        println!("COORDINATED_LOCAL_FACTORS_PRESERVE_PRODUCT=true FALSE_PCS_OBLIGATION=true");
        println!(
            "ACTUAL_VIRTUAL_CONSUMERS_PASS requests={} reductions={} direct={} bytes={}",
            claims.len(),
            proof.reductions.len(),
            opened.direct.len(),
            bytes.len()
        );
    }
}
