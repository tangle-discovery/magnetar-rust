//! Compact initial RAM image and F256 evaluation reduction.
//!
//! A committed row has the real29 word address at columns0..29 and its
//! value at columns64..128. Remaining bits and unused rows are zero.
//! Storage depends on nonzero contents, never the highest address.
//! For a padded32 word point r and value-bit point q, prove
//! M0(q,r) = prod_{29..32}(1+r_i) * sum_j value_q(j) *
//!           prod_{0..29}(1+r_i+address_i(j)).
//! The row sumcheck has degree30. All29 address claims and the compressed
//! value claim MUST be opened against trusted cm_RAM0 by the caller.
use crate::memwire256::{absorb_fld, absorb_flds, challenge_fld, col_weights, StageClaim};
use crate::wire::{put_field256, put_u32, SectionReader};
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mvm::elf::Program;
use std::collections::BTreeMap;

pub const WORD_BITS: usize = 29;
pub const PADDED_WORD_BITS: usize = 32;
pub const ROW_BITS: usize = 128;
pub const MIN_ROWS: usize = 128;
pub const DEGREE: usize = WORD_BITS + 1;
pub const INITIAL_COMPONENT: u32 = 0;

#[derive(Clone, Debug)]
pub struct InitialImage {
    /// Nonzero words, strictly sorted by REAL address; no dummy entry.
    pub entries: Vec<(usize, u64)>,
    pub log_rows: usize,
}
impl InitialImage {
    pub fn from_program(prog: &Program) -> Result<Self, String> {
        let mut words = BTreeMap::<usize, u64>::new();
        for (base, bytes) in &prog.dsegs {
            let end = (*base as u64)
                .checked_add(bytes.len() as u64)
                .ok_or("initial image range overflow")?;
            if end > (1u64 << 32) {
                return Err("initial image outside the 32-bit byte ABI".into());
            }
            for (offset, &byte) in bytes.iter().enumerate() {
                if byte == 0 {
                    continue;
                }
                let address = *base as usize + offset;
                *words.entry(address >> 3).or_default() |= (byte as u64) << (8 * (address & 7));
            }
        }
        let entries: Vec<_> = words.into_iter().collect();
        let rows = entries.len().max(MIN_ROWS).next_power_of_two();
        Ok(Self {
            entries,
            log_rows: rows.trailing_zeros() as usize,
        })
    }
    pub fn packed_table(&self) -> Vec<K> {
        let mut out = vec![K::ZERO; 1usize << self.log_rows];
        for (row, &(address, value)) in self.entries.iter().enumerate() {
            out[row] = K(address as u128 | ((value as u128) << 64));
        }
        out
    }
    pub fn bit_table(&self) -> Vec<u8> {
        let mut out = vec![0; ROW_BITS << self.log_rows];
        for (row, &(address, value)) in self.entries.iter().enumerate() {
            for bit in 0..WORD_BITS {
                out[(row << 7) | bit] = ((address >> bit) & 1) as u8;
            }
            for bit in 0..64 {
                out[(row << 7) | 64 | bit] = ((value >> bit) & 1) as u8;
            }
        }
        out
    }
}

#[derive(Clone, Debug)]
pub struct InitialProof {
    pub rounds: Vec<Vec<F256>>,
    /// Address bits0..29, then the q-compressed word.
    pub terminal: Vec<F256>,
}
fn prefix(
    tr: &mut Transcript,
    log_rows: usize,
    q: &[F256],
    r: &[F256],
    value: F256,
) -> Result<F256, String> {
    if !(7..=29).contains(&log_rows) || q.len() != 6 || r.len() != PADDED_WORD_BITS {
        return Err("sparse RAM0 evaluation geometry".into());
    }
    tr.absorb_bytes(dom::TWIST, b"Magnetar/RAM0/sparse-real29/padded32/v1");
    tr.absorb_u32(dom::TWIST, log_rows as u32);
    absorb_flds(tr, dom::TWIST, q);
    absorb_flds(tr, dom::TWIST, r);
    absorb_fld(tr, dom::TWIST, value);
    Ok(r[WORD_BITS..]
        .iter()
        .fold(F256::ONE, |a, &x| a.mul(F256::ONE.add(x))))
}
fn poly(cs: &[F256], x: F256) -> F256 {
    cs.iter().rev().fold(F256::ZERO, |v, &c| v.mul(x).add(c))
}
fn terminal_claims(point: &[F256], q: &[F256], terminal: &[F256]) -> Vec<StageClaim> {
    let mut claims = Vec::with_capacity(DEGREE);
    for bit in 0..WORD_BITS {
        let mut p: Vec<_> = (0..7)
            .map(|i| {
                if (bit >> i) & 1 == 1 {
                    F256::ONE
                } else {
                    F256::ZERO
                }
            })
            .collect();
        p.extend_from_slice(point);
        claims.push(StageClaim {
            code: INITIAL_COMPONENT,
            point: p,
            value: terminal[bit],
        });
    }
    let mut p = q.to_vec();
    p.push(F256::ONE);
    p.extend_from_slice(point);
    claims.push(StageClaim {
        code: INITIAL_COMPONENT,
        point: p,
        value: terminal[WORD_BITS],
    });
    claims
}
/// Returns a reduction proof and residual claims awaiting trusted PCS openings.
pub fn prove(
    tr: &mut Transcript,
    image: &InitialImage,
    q: &[F256],
    r: &[F256],
    value: F256,
) -> Result<(InitialProof, Vec<StageClaim>), String> {
    let tail = prefix(tr, image.log_rows, q, r, value)?;
    let rows = 1 << image.log_rows;
    let weights = col_weights(q);
    let mut factors = vec![vec![F256::ZERO; rows]; DEGREE];
    for bit in 0..WORD_BITS {
        factors[bit].fill(F256::ONE.add(r[bit]));
    }
    for (j, &(address, word)) in image.entries.iter().enumerate() {
        for bit in 0..WORD_BITS {
            if (address >> bit) & 1 == 1 {
                factors[bit][j] = factors[bit][j].add(F256::ONE);
            }
        }
        factors[WORD_BITS][j] = (0..64)
            .filter(|bit| (word >> bit) & 1 == 1)
            .fold(F256::ZERO, |acc, bit| acc.add(weights[bit]));
    }
    let honest = (0..rows).fold(F256::ZERO, |sum, j| {
        sum.add(factors.iter().fold(tail, |acc, col| acc.mul(col[j])))
    });
    if honest != value {
        return Err("sparse RAM0 supplied value differs from initial image".into());
    }
    let mut rounds = Vec::with_capacity(image.log_rows);
    let mut point = Vec::with_capacity(image.log_rows);
    for _ in 0..image.log_rows {
        let mut message = vec![F256::ZERO; DEGREE + 1];
        for j in 0..factors[0].len() / 2 {
            let mut product = vec![tail];
            for col in &factors {
                let lo = col[2 * j];
                let delta = lo.add(col[2 * j + 1]);
                let mut next = vec![F256::ZERO; product.len() + 1];
                for (k, &c) in product.iter().enumerate() {
                    next[k] = next[k].add(c.mul(lo));
                    next[k + 1] = next[k + 1].add(c.mul(delta));
                }
                product = next;
            }
            for (got, x) in message.iter_mut().zip(product) {
                *got = got.add(x);
            }
        }
        absorb_flds(tr, dom::TWIST, &message);
        let challenge = challenge_fld(tr, dom::TWIST);
        point.push(challenge);
        rounds.push(message);
        for col in &mut factors {
            mpoly::mle_bind256(col, challenge);
        }
    }
    let mut terminal: Vec<_> = (0..WORD_BITS)
        .map(|bit| factors[bit][0].add(F256::ONE).add(r[bit]))
        .collect();
    terminal.push(factors[WORD_BITS][0]);
    absorb_flds(tr, dom::TWIST, &terminal);
    let claims = terminal_claims(&point, q, &terminal);
    Ok((InitialProof { rounds, terminal }, claims))
}
/// Checks the reduction only. Every returned claim still requires cm_RAM0 PCS.
pub fn verify(
    tr: &mut Transcript,
    log_rows: usize,
    q: &[F256],
    r: &[F256],
    value: F256,
    proof: &InitialProof,
) -> Result<Vec<StageClaim>, String> {
    let tail = prefix(tr, log_rows, q, r, value)?;
    if proof.rounds.len() != log_rows || proof.terminal.len() != DEGREE {
        return Err("sparse RAM0 proof dimensions".into());
    }
    let mut expected = value;
    let mut point = Vec::with_capacity(log_rows);
    for message in &proof.rounds {
        if message.len() != DEGREE + 1 {
            return Err("sparse RAM0 round degree".into());
        }
        absorb_flds(tr, dom::TWIST, message);
        if message[0].add(poly(message, F256::ONE)) != expected {
            return Err("sparse RAM0 sumcheck does not telescope".into());
        }
        let challenge = challenge_fld(tr, dom::TWIST);
        point.push(challenge);
        expected = poly(message, challenge);
    }
    absorb_flds(tr, dom::TWIST, &proof.terminal);
    let mut final_value = tail.mul(proof.terminal[WORD_BITS]);
    for bit in 0..WORD_BITS {
        final_value = final_value.mul(F256::ONE.add(r[bit]).add(proof.terminal[bit]));
    }
    if final_value != expected {
        return Err("sparse RAM0 terminal identity".into());
    }
    Ok(terminal_claims(&point, q, &proof.terminal))
}
pub fn to_bytes(proof: &InitialProof) -> Vec<u8> {
    let mut bytes = Vec::new();
    put_u32(&mut bytes, 1);
    put_u32(&mut bytes, proof.rounds.len() as u32);
    for message in &proof.rounds {
        for &field in message {
            put_field256(&mut bytes, field);
        }
    }
    for &field in &proof.terminal {
        put_field256(&mut bytes, field);
    }
    bytes
}
pub fn from_bytes(bytes: &[u8], log_rows: usize) -> Result<InitialProof, String> {
    if !(7..=29).contains(&log_rows) || bytes.len() != 8 + 32 * ((DEGREE + 1) * log_rows + DEGREE) {
        return Err("sparse RAM0 codec length/geometry".into());
    }
    let mut sr = SectionReader::new(bytes);
    if sr.u32().map_err(|e| e.to_string())? != 1
        || sr.u32().map_err(|e| e.to_string())? as usize != log_rows
    {
        return Err("sparse RAM0 codec version/round count".into());
    }
    let mut rounds = Vec::with_capacity(log_rows);
    for _ in 0..log_rows {
        rounds.push(sr.fields256(DEGREE + 1).map_err(|e| e.to_string())?);
    }
    let terminal = sr.fields256(DEGREE).map_err(|e| e.to_string())?;
    if !sr.done() {
        return Err("sparse RAM0 trailing bytes".into());
    }
    Ok(InitialProof { rounds, terminal })
}
