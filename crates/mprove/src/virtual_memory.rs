//! Original-point F256 BinaryTwist value consumer (Magnetar §4.4).
//!
//! Select a cell with committed one-hot chunks, then reconstruct its history
//! from committed write chunks and increments. Address rounds stream sparse
//! tails; the only history table materialized is T values at ONE field point.
//! No register/RAM value segment or cells-by-cycles history is committed.
use crate::virtual_bytecode::Claim;
use crate::wire::{put_field256, put_fields256, put_u32, SectionReader};
use marith::layout::SegId;
use mfield::{tower256::F256 as F, K};
use mhash::{dom, Transcript};
use mmem::twist::TwistTrace;
use msumcheck::{SumcheckBuilder, SumcheckVerifier};
use std::collections::HashMap;

pub type InitialClaim = (Vec<F>, F);

#[derive(Clone, Copy, Debug)]
pub struct Geometry {
    pub log_t: usize,
    pub a: usize,
    pub d: usize,
    pub reads: usize,
    pub component_base: u32,
    pub increment_code: u32,
    pub registers: bool,
    pub log_words: usize,
}

impl Geometry {
    pub fn registers(log_t: usize) -> Self {
        Self {
            log_t,
            a: crate::memwire::REGS_A,
            d: crate::memwire::REGS_D,
            reads: 2,
            component_base: crate::memwire::AUX_OH_RS1,
            increment_code: crate::memwire::AUX_INC_REGS,
            registers: true,
            log_words: 0,
        }
    }
    pub fn ram(log_t: usize, log_words: usize) -> Self {
        Self {
            log_t,
            a: crate::memwire::RAM_A,
            d: crate::memwire::RAM_D,
            reads: 1,
            component_base: crate::memwire::AUX_OH_RAMR,
            increment_code: crate::memwire::AUX_INC_RAM,
            registers: false,
            log_words,
        }
    }
    fn port(self, code: u32) -> Result<usize, String> {
        let ids = if self.registers {
            vec![SegId::Rs1v, SegId::Rs2v, SegId::Rdv]
        } else {
            vec![SegId::RamR, SegId::RamWv]
        };
        ids.iter()
            .position(|s| s.code() == code)
            .ok_or("virtual memory input code".into())
    }
    fn check(self, inputs: &[Claim]) -> Result<(), String> {
        if self.log_t > 24
            || self.a == 0
            || self.a > 30
            || self.d == 0
            || self.a % self.d != 0
            || self.a / self.d > 10
            || self.log_words > self.a
            || self.reads != if self.registers { 2 } else { 1 }
            || inputs.is_empty()
        {
            return Err("virtual memory geometry".into());
        }
        for (c, p, _) in inputs {
            self.port(*c)?;
            if p.len() != 6 + self.log_t {
                return Err("virtual memory input point".into());
            }
        }
        Ok(())
    }
}

pub fn owns(code: u32) -> bool {
    [
        SegId::Rs1v,
        SegId::Rs2v,
        SegId::Rdv,
        SegId::RamR,
        SegId::RamWv,
    ]
    .iter()
    .any(|s| s.code() == code)
}

#[derive(Clone, Debug)]
pub struct Reduction {
    pub select: Vec<Vec<F>>,
    pub components: Vec<F>,
    pub history: F,
    pub post_increment: F,
    pub initial: F,
    pub history_rounds: Vec<Vec<F>>,
    pub write_components: Vec<F>,
    pub increment: F,
}
#[derive(Clone, Debug)]
pub struct Proof {
    pub values: Vec<Reduction>,
}

fn eq_index(point: &[F], index: usize) -> F {
    point.iter().enumerate().fold(F::ONE, |s, (i, &r)| {
        s.mul(if (index >> i) & 1 == 1 {
            r
        } else {
            F::ONE.add(r)
        })
    })
}
fn fold_word(word: u64, weights: &[F]) -> F {
    (0..64).fold(F::ZERO, |s, b| {
        if (word >> b) & 1 == 1 {
            s.add(weights[b])
        } else {
            s
        }
    })
}
fn initial_words(g: Geometry, ram: &[u64]) -> Result<Vec<u64>, String> {
    if g.registers {
        let mut w = vec![0; 1 << g.a];
        w[mmem::twist::REG_SP_INDEX] = mmem::twist::REG_SP_WORD;
        Ok(w)
    } else if ram.len() == 1usize << g.log_words {
        Ok(ram.to_vec())
    } else {
        Err("virtual memory initial table shape".into())
    }
}
fn bind_inputs(g: Geometry, inputs: &[Claim], ts: &mut Transcript) {
    let mut shape = vec![
        g.log_t as u64,
        g.a as u64,
        g.d as u64,
        g.reads as u64,
        g.component_base as u64,
        g.increment_code as u64,
        g.registers as u64,
        g.log_words as u64,
        inputs.len() as u64,
    ];
    let mut values = vec![];
    for (c, p, y) in inputs {
        shape.push(*c as u64);
        values.extend_from_slice(p);
        values.push(*y);
    }
    msumcheck::absorb_frame(
        ts,
        dom::TWIST,
        b"virtual-memory-inputs-v1",
        &shape,
        0,
        &values,
    );
}
fn bind_value(index: usize, code: u32, ts: &mut Transcript) {
    msumcheck::absorb_frame(
        ts,
        dom::TWIST,
        b"virtual-memory-value-v1",
        &[index as u64, code as u64],
        0,
        &[],
    );
}
fn bind_select(g: Geometry, p: &Reduction, ts: &mut Transcript) {
    let mut v = p.components.clone();
    v.extend_from_slice(&[p.history, p.post_increment, p.initial]);
    msumcheck::absorb_frame(
        ts,
        dom::TWIST,
        b"virtual-memory-select-terminal-v1",
        &[g.a as u64, g.d as u64, g.log_t as u64],
        0,
        &v,
    );
}
fn bind_history(g: Geometry, p: &Reduction, ts: &mut Transcript) {
    let mut v = p.write_components.clone();
    v.push(p.increment);
    msumcheck::absorb_frame(
        ts,
        dom::TWIST,
        b"virtual-memory-history-terminal-v1",
        &[g.d as u64, g.log_t as u64],
        0,
        &v,
    );
}

fn initial_value(g: Geometry, column: &[F], address: &[F], message: F) -> F {
    if g.registers {
        fold_word(mmem::twist::REG_SP_WORD, &mpoly::eq_table256(column))
            .mul(eq_index(address, mmem::twist::REG_SP_INDEX))
    } else {
        address[g.log_words..]
            .iter()
            .fold(message, |s, r| s.mul(F::ONE.add(*r)))
    }
}
fn component_claims(
    g: Geometry,
    port: usize,
    address: &[F],
    row: &[F],
    values: &[F],
) -> Vec<Claim> {
    let width = g.a / g.d;
    values
        .iter()
        .enumerate()
        .map(|(h, &value)| {
            let mut p = address[h * width..(h + 1) * width].to_vec();
            p.extend_from_slice(row);
            (g.component_base + (port * g.d + h) as u32, p, value)
        })
        .collect()
}
fn increment_claim(g: Geometry, column: &[F], row: &[F], value: F) -> Claim {
    let mut p = column.to_vec();
    p.extend_from_slice(row);
    (g.increment_code, p, value)
}
fn emit(
    g: Geometry,
    input: &Claim,
    port: usize,
    p: &Reduction,
    select_point: &[F],
    history_point: &[F],
) -> (Vec<Claim>, Vec<InitialClaim>) {
    let (address, row) = select_point.split_at(g.a);
    let column = &input.1[..6];
    let mut out = component_claims(g, port, address, row, &p.components);
    if port == g.reads {
        out.push(increment_claim(g, column, row, p.post_increment));
    }
    out.extend(component_claims(
        g,
        g.reads,
        address,
        history_point,
        &p.write_components,
    ));
    out.push(increment_claim(g, column, history_point, p.increment));
    let initial = if g.registers {
        vec![]
    } else {
        let mut point = column.to_vec();
        point.extend_from_slice(&address[..g.log_words]);
        vec![(point, p.initial)]
    };
    (out, initial)
}

/// Quadratic sparse address rounds for the read/write select identity.
fn select_prove(
    g: Geometry,
    input: &Claim,
    port: usize,
    trace: &TwistTrace,
    initial: &[u64],
    ts: &mut Transcript,
) -> Result<(Reduction, Vec<F>, Vec<F>), String> {
    let t = 1usize << g.log_t;
    let width = g.a / g.d;
    let seq = if port < g.reads {
        &trace.read_addrs[port]
    } else {
        &trace.write_addrs
    };
    let column = &input.1[..6];
    let weights = mpoly::eq_table256(column);
    let inc: Vec<F> = trace.incs.iter().map(|w| fold_word(*w, &weights)).collect();
    let m0: Vec<(usize, F)> = initial
        .iter()
        .enumerate()
        .filter(|(_, w)| **w != 0)
        .map(|(i, w)| (i, fold_word(*w, &weights)))
        .collect();
    let eqj = mpoly::eq_table256(&input.1[6..]);
    let (mut rp, mut wp) = (vec![F::ONE; t], vec![F::ONE; t]);
    let mut check = SumcheckVerifier::new(input.2, g.a + g.log_t);
    let mut rounds = vec![];
    for v in 0..g.a {
        let mut history: HashMap<usize, (F, F)> = HashMap::new();
        for &(k, value) in &m0 {
            let w = eq_index(&check.challenges, k).mul(value);
            let e = history.entry(k >> (v + 1)).or_insert((F::ZERO, F::ZERO));
            e.0 = e.0.add(if (k >> v) & 1 == 0 { w } else { F::ZERO });
            e.1 = e.1.add(w);
        }
        let mut poly = vec![F::ZERO; 3];
        for j in 0..t {
            let (h0, h1) = history
                .get(&(seq[j] >> (v + 1)))
                .copied()
                .unwrap_or((F::ZERO, F::ZERO));
            let h0 = if port == g.reads { h0.add(inc[j]) } else { h0 };
            let l0 = if (seq[j] >> v) & 1 == 0 {
                rp[j]
            } else {
                F::ZERO
            };
            let l1 = rp[j];
            poly[0] = poly[0].add(eqj[j].mul(l0.mul(h0)));
            poly[1] = poly[1].add(eqj[j].mul(l0.mul(h1).add(l1.mul(h0))));
            poly[2] = poly[2].add(eqj[j].mul(l1.mul(h1)));
            let w = wp[j].mul(inc[j]);
            let e = history
                .entry(trace.write_addrs[j] >> (v + 1))
                .or_insert((F::ZERO, F::ZERO));
            e.0 = e.0.add(if (trace.write_addrs[j] >> v) & 1 == 0 {
                w
            } else {
                F::ZERO
            });
            e.1 = e.1.add(w);
        }
        let r = check
            .round(ts, dom::TWIST, &poly, 2)
            .map_err(|e| format!("virtual memory address round: {e}"))?;
        for j in 0..t {
            rp[j] = rp[j].mul(if (seq[j] >> v) & 1 == 1 {
                r
            } else {
                F::ONE.add(r)
            });
            wp[j] = wp[j].mul(if (trace.write_addrs[j] >> v) & 1 == 1 {
                r
            } else {
                F::ONE.add(r)
            });
        }
        rounds.push(poly);
    }
    let address = check.challenges.clone();
    let initial_full = m0
        .iter()
        .fold(F::ZERO, |s, (k, v)| s.add(eq_index(&address, *k).mul(*v)));
    let mut prefix = initial_full;
    let mut selected_history = Vec::with_capacity(t);
    for j in 0..t {
        selected_history.push(if port == g.reads {
            prefix.add(inc[j])
        } else {
            prefix
        });
        prefix = prefix.add(wp[j].mul(inc[j]));
    }
    let mut factors = vec![eqj];
    for h in 0..g.d {
        factors.push(
            seq.iter()
                .map(|k| eq_index(&address[h * width..(h + 1) * width], *k >> (h * width)))
                .collect(),
        );
    }
    factors.push(selected_history);
    let mut builder = SumcheckBuilder::new256(vec![factors]);
    for _ in 0..g.log_t {
        let poly = builder.round_polynomial();
        let r = check
            .round(ts, dom::TWIST, &poly, g.d + 2)
            .map_err(|e| format!("virtual memory cycle round: {e}"))?;
        builder.bind(r);
        rounds.push(poly);
    }
    let finals = builder.finish().remove(0);
    let point = check.challenges;
    let row = &point[g.a..];
    let post_increment = if port == g.reads {
        mpoly::fold_table256(&inc, row)
    } else {
        F::ZERO
    };
    let message = if g.registers {
        initial_full
    } else {
        initial.iter().enumerate().fold(F::ZERO, |s, (k, w)| {
            s.add(eq_index(&address[..g.log_words], k).mul(fold_word(*w, &weights)))
        })
    };
    let proof = Reduction {
        select: rounds,
        components: finals[1..1 + g.d].to_vec(),
        history: finals[1 + g.d].add(post_increment),
        post_increment,
        initial: message,
        history_rounds: vec![],
        write_components: vec![],
        increment: F::ZERO,
    };
    Ok((proof, point, inc))
}

fn history_prove(
    g: Geometry,
    p: &mut Reduction,
    point: &[F],
    inc: &[F],
    trace: &TwistTrace,
    column: &[F],
    ts: &mut Transcript,
) -> Result<Vec<F>, String> {
    let (address, row) = point.split_at(g.a);
    let width = g.a / g.d;
    let t = 1usize << g.log_t;
    let eqj = mpoly::eq_table256(row);
    let mut lt = vec![F::ZERO; t];
    let mut suffix = F::ZERO;
    for j in (0..t).rev() {
        lt[j] = suffix;
        suffix = suffix.add(eqj[j]);
    }
    let mut factors = vec![lt];
    for h in 0..g.d {
        factors.push(
            trace
                .write_addrs
                .iter()
                .map(|k| eq_index(&address[h * width..(h + 1) * width], *k >> (h * width)))
                .collect(),
        );
    }
    factors.push(inc.to_vec());
    let mut builder = SumcheckBuilder::new256(vec![factors]);
    let mut check = SumcheckVerifier::new(
        p.history.add(initial_value(g, column, address, p.initial)),
        g.log_t,
    );
    for _ in 0..g.log_t {
        let poly = builder.round_polynomial();
        let r = check
            .round(ts, dom::TWIST, &poly, g.d + 2)
            .map_err(|e| format!("virtual memory history round: {e}"))?;
        builder.bind(r);
        p.history_rounds.push(poly);
    }
    let finals = builder.finish().remove(0);
    p.write_components = finals[1..1 + g.d].to_vec();
    p.increment = finals[1 + g.d];
    Ok(check.challenges)
}

pub fn prove(
    g: Geometry,
    inputs: &[Claim],
    trace: &TwistTrace,
    ram_words: &[u64],
    ts: &mut Transcript,
) -> Result<(Proof, Vec<Claim>, Vec<InitialClaim>), String> {
    g.check(inputs)?;
    let t = 1usize << g.log_t;
    if trace.n != g.log_t
        || trace.a != g.a
        || trace.read_addrs.len() != g.reads
        || trace.write_addrs.len() != t
        || trace.incs.len() != t
        || trace.read_addrs.iter().any(|r| r.len() != t)
        || trace
            .read_addrs
            .iter()
            .flatten()
            .chain(&trace.write_addrs)
            .any(|a| *a >= 1usize << g.a)
    {
        return Err("virtual memory witness shape".into());
    }
    let initial = initial_words(g, ram_words)?;
    bind_inputs(g, inputs, ts);
    let (mut values, mut claims, mut initials) = (vec![], vec![], vec![]);
    for (index, input) in inputs.iter().enumerate() {
        let port = g.port(input.0)?;
        bind_value(index, input.0, ts);
        let (mut p, point, inc) = select_prove(g, input, port, trace, &initial, ts)?;
        bind_select(g, &p, ts);
        let history_point = history_prove(g, &mut p, &point, &inc, trace, &input.1[..6], ts)?;
        bind_history(g, &p, ts);
        let (out, init) = emit(g, input, port, &p, &point, &history_point);
        claims.extend(out);
        initials.extend(init);
        values.push(p);
    }
    Ok((Proof { values }, claims, initials))
}

pub fn verify(
    g: Geometry,
    inputs: &[Claim],
    proof: &Proof,
    ts: &mut Transcript,
) -> Result<(Vec<Claim>, Vec<InitialClaim>), String> {
    g.check(inputs)?;
    if proof.values.len() != inputs.len() {
        return Err("virtual memory proof count".into());
    }
    bind_inputs(g, inputs, ts);
    let (mut claims, mut initials) = (vec![], vec![]);
    for (index, (input, p)) in inputs.iter().zip(&proof.values).enumerate() {
        let port = g.port(input.0)?;
        if p.select.len() != g.a + g.log_t
            || p.history_rounds.len() != g.log_t
            || p.components.len() != g.d
            || p.write_components.len() != g.d
        {
            return Err("virtual memory reduction shape".into());
        }
        if port < g.reads && p.post_increment != F::ZERO {
            return Err("virtual memory read has post increment".into());
        }
        bind_value(index, input.0, ts);
        let mut select = SumcheckVerifier::new(input.2, g.a + g.log_t);
        for (i, r) in p.select.iter().enumerate() {
            select
                .round(ts, dom::TWIST, r, if i < g.a { 2 } else { g.d + 2 })
                .map_err(|e| format!("virtual memory select: {e}"))?;
        }
        let point = &select.challenges;
        let (address, row) = point.split_at(g.a);
        let product = p.components.iter().fold(F::ONE, |s, v| s.mul(*v));
        select
            .final_check(
                mpoly::eq_points256(&input.1[6..], row)
                    .mul(product)
                    .mul(p.history.add(p.post_increment)),
            )
            .map_err(|e| format!("virtual memory select terminal: {e}"))?;
        let initial = initial_value(g, &input.1[..6], address, p.initial);
        if g.registers && initial != p.initial {
            return Err("virtual memory public register initial value".into());
        }
        bind_select(g, p, ts);
        let mut history = SumcheckVerifier::new(p.history.add(initial), g.log_t);
        for r in &p.history_rounds {
            history
                .round(ts, dom::TWIST, r, g.d + 2)
                .map_err(|e| format!("virtual memory history: {e}"))?;
        }
        let product = p
            .write_components
            .iter()
            .fold(p.increment, |s, v| s.mul(*v));
        history
            .final_check(product.mul(crate::virtual_state::less_than(&history.challenges, row)?))
            .map_err(|e| format!("virtual memory history terminal: {e}"))?;
        bind_history(g, p, ts);
        let (out, init) = emit(g, input, port, p, point, &history.challenges);
        claims.extend(out);
        initials.extend(init);
    }
    Ok((claims, initials))
}

pub fn to_bytes(proof: &Proof) -> Vec<u8> {
    let mut b = vec![];
    put_u32(&mut b, proof.values.len() as u32);
    for p in &proof.values {
        for r in &p.select {
            put_fields256(&mut b, r);
        }
        put_fields256(&mut b, &p.components);
        for v in [p.history, p.post_increment, p.initial] {
            put_field256(&mut b, v);
        }
        for r in &p.history_rounds {
            put_fields256(&mut b, r);
        }
        put_fields256(&mut b, &p.write_components);
        put_field256(&mut b, p.increment);
    }
    b
}
pub fn from_bytes(bytes: &[u8], g: Geometry, inputs: &[Claim]) -> Result<Proof, String> {
    g.check(inputs)?;
    let mut r = SectionReader::new(bytes);
    let n = r.u32().map_err(|e| e.to_string())? as usize;
    if n != inputs.len() {
        return Err("virtual memory wire count".into());
    }
    let mut values = vec![];
    for _ in 0..n {
        let select = (0..g.a + g.log_t)
            .map(|i| {
                r.fields256(if i < g.a { 3 } else { g.d + 3 })
                    .map_err(|e| e.to_string())
            })
            .collect::<Result<_, _>>()?;
        let components = r.fields256(g.d).map_err(|e| e.to_string())?;
        let history = r.field256().map_err(|e| e.to_string())?;
        let post_increment = r.field256().map_err(|e| e.to_string())?;
        let initial = r.field256().map_err(|e| e.to_string())?;
        let history_rounds = (0..g.log_t)
            .map(|_| r.fields256(g.d + 3).map_err(|e| e.to_string()))
            .collect::<Result<_, _>>()?;
        let write_components = r.fields256(g.d).map_err(|e| e.to_string())?;
        let increment = r.field256().map_err(|e| e.to_string())?;
        values.push(Reduction {
            select,
            components,
            history,
            post_increment,
            initial,
            history_rounds,
            write_components,
            increment,
        });
    }
    if !r.done() {
        return Err("virtual memory trailing bytes".into());
    }
    Ok(Proof { values })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn point(n: usize, seed: u32) -> Vec<F> {
        let mut t = Transcript::new("virtual-memory-independent-oracle");
        t.absorb_u32(dom::TWIST, seed);
        (0..n).map(|_| t.challenge_field256(dom::TWIST)).collect()
    }
    fn eval_words(words: &[u64], p: &[F]) -> F {
        let ec = mpoly::eq_table256(&p[..6]);
        let er = mpoly::eq_table256(&p[6..]);
        words.iter().enumerate().fold(F::ZERO, |s, (j, w)| {
            s.add(er[j].mul((0..64).fold(F::ZERO, |v, b| {
                if (w >> b) & 1 == 1 {
                    v.add(ec[b])
                } else {
                    v
                }
            })))
        })
    }
    fn reference(g: Geometry, trace: &TwistTrace, initial: &[u64]) -> Vec<Vec<u64>> {
        let mut cells: HashMap<usize, u64> =
            initial.iter().enumerate().map(|(i, w)| (i, *w)).collect();
        let mut values = vec![vec![]; g.reads + 1];
        for j in 0..1usize << g.log_t {
            for port in 0..g.reads {
                values[port].push(*cells.get(&trace.read_addrs[port][j]).unwrap_or(&0));
            }
            let a = trace.write_addrs[j];
            let after = *cells.get(&a).unwrap_or(&0) ^ trace.incs[j];
            values[g.reads].push(after);
            cells.insert(a, after);
        }
        values
    }
    fn exercise(registers: bool) {
        let g = if registers {
            Geometry::registers(4)
        } else {
            Geometry::ram(4, 3)
        };
        let t = 1 << g.log_t;
        let initial = initial_words(
            g,
            if registers {
                &[]
            } else {
                &[0, 5, 19, 0, 0x8000_0000_0000_0011, 71, 0, 101]
            },
        )
        .unwrap();
        let addresses: Vec<usize> = (0..t)
            .map(|j| {
                if !registers && j % 4 == 3 {
                    (1 << 26) + (j % 7)
                } else {
                    j % 7
                }
            })
            .collect();
        let reads = (0..g.reads)
            .map(|port| {
                (0..t)
                    .map(|j| {
                        if registers && j % 5 == 0 {
                            mmem::twist::REG_SP_INDEX
                        } else {
                            addresses[(j + port + 3) % t]
                        }
                    })
                    .collect()
            })
            .collect();
        let trace = TwistTrace {
            n: g.log_t,
            a: g.a,
            read_addrs: reads,
            write_addrs: addresses,
            incs: (0..t)
                .map(|j| 0xc739_5b1d_83af_062eu64.wrapping_mul(j as u64 * 2 + 1))
                .collect(),
            m0: initial.clone(),
        };
        let expected = reference(g, &trace, &initial);
        let ids = if registers {
            vec![SegId::Rs1v, SegId::Rs2v, SegId::Rdv]
        } else {
            vec![SegId::RamR, SegId::RamWv]
        };
        let mut inputs = vec![];
        for (i, id) in ids.iter().enumerate() {
            let p = point(6 + g.log_t, i as u32);
            inputs.push((id.code(), p.clone(), eval_words(&expected[i], &p)));
        }
        // Existing legacy stages may hand us embedded F128 points. They are
        // accepted too, while the new reduction's actual draws remain F256.
        let p: Vec<F> = point(6 + g.log_t, 19)
            .into_iter()
            .map(|v| F::from_k(v.lo))
            .collect();
        inputs.push((ids[0].code(), p.clone(), eval_words(&expected[0], &p)));
        let start = || {
            let mut t = Transcript::new("virtual-memory-consumer");
            t.absorb_bytes(dom::PCS, &[93; 32]);
            t
        };
        let mut tp = start();
        let (proof, claims, m0) = prove(
            g,
            &inputs,
            &trace,
            if registers { &[] } else { &initial },
            &mut tp,
        )
        .unwrap();
        let proof = from_bytes(&to_bytes(&proof), g, &inputs).unwrap();
        let mut tv = start();
        let (checked, checked_m0) = verify(g, &inputs, &proof, &mut tv).unwrap();
        assert_eq!(claims, checked);
        assert_eq!(m0, checked_m0);
        assert_eq!(
            tp.challenge_field256(dom::PCS),
            tv.challenge_field256(dom::PCS)
        );
        let width = g.a / g.d;
        for (code, p, v) in &checked {
            let expected = if *code == g.increment_code {
                eval_words(&trace.incs, p)
            } else {
                let relative = (*code - g.component_base) as usize;
                let (port, h) = (relative / g.d, relative % g.d);
                let seq = if port < g.reads {
                    &trace.read_addrs[port]
                } else {
                    &trace.write_addrs
                };
                let er = mpoly::eq_table256(&p[width..]);
                let ec = mpoly::eq_table256(&p[..width]);
                seq.iter().enumerate().fold(F::ZERO, |s, (j, k)| {
                    s.add(er[j].mul(ec[(k >> (h * width)) & ((1 << width) - 1)]))
                })
            };
            assert_eq!(*v, expected, "committed component {code} oracle mismatch");
        }
        if registers {
            assert!(checked_m0.is_empty());
        } else {
            assert_eq!(checked_m0.len(), inputs.len());
            for (p, v) in &checked_m0 {
                assert_eq!(*v, eval_words(&initial, p));
            }
        }
        assert!(proof
            .values
            .iter()
            .flat_map(|v| v.select.iter().flatten())
            .any(|v| v.hi != K::ZERO));
        for i in 0..inputs.len() {
            let mut bad = inputs.clone();
            bad[i].2 = bad[i].2.add(F {
                lo: K::ZERO,
                hi: K::ONE,
            });
            assert!(verify(g, &bad, &proof, &mut start()).is_err());
            let mut bad = inputs.clone();
            bad[i].1[0] = bad[i].1[0].add(F {
                lo: K::ZERO,
                hi: K::ONE,
            });
            assert!(verify(g, &bad, &proof, &mut start()).is_err());
        }
        for field in 0..7 {
            let mut bad = proof.clone();
            let v = &mut bad.values[0];
            match field {
                0 => v.select[0][0] = v.select[0][0].add(F::ONE),
                1 => v.components[0] = v.components[0].add(F::ONE),
                2 => v.history = v.history.add(F::ONE),
                3 => v.initial = v.initial.add(F::ONE),
                4 => v.history_rounds[0][0] = v.history_rounds[0][0].add(F::ONE),
                5 => v.write_components[0] = v.write_components[0].add(F::ONE),
                _ => v.increment = v.increment.add(F::ONE),
            }
            assert!(
                verify(g, &inputs, &bad, &mut start()).is_err(),
                "modified {field}"
            );
        }
        let mut bad = proof.clone();
        bad.values[0].post_increment = F::ONE;
        assert!(verify(g, &inputs, &bad, &mut start()).is_err());
        assert!(from_bytes(&[to_bytes(&proof), vec![0]].concat(), g, &inputs).is_err());
        println!("VIRTUAL_MEMORY {} original F256 values match independent read-before-write memory simulation; every emitted chunk/increment/initial claim matches oracle; modified proofs rejected",if registers{"register"}else{"RAM"});
    }
    #[test]
    fn virtual_memory_register_original_point_consumer() {
        exercise(true);
    }
    #[test]
    fn virtual_memory_ram_original_point_consumer() {
        exercise(false);
    }
}
