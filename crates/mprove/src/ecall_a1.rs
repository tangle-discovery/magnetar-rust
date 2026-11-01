//! Full-width, constant-address third register read for ECALL consumers.
//!
//! EC_A1 holds x11 before each cycle, including non-ECALL rows. Since x11
//! starts at zero, swapping the prefix XOR with a random cycle fold gives
//! A1(q,r) = sum_s LT(s,r) WaLo(3,s) WaHi(1,s) IncRegs(q,s).
//! This n-round degree-four reduction uses existing register auxiliaries.
//! Every returned claim MUST enter the surrounding single Mosaic argument.
//! It does not by itself enforce the ECALL-3 length range; marith owns that.

use crate::memshape256::{
    eq_table, lt_mle, sc_prove_bound, sc_verify_bound, Factor, Product, RoundMsg, SumcheckInstance,
    SumcheckProof, TableClaim, TableFactor,
};
use crate::memwire256::{col_weights, StageClaim, AUX_INC_REGS, AUX_OH_RD};
use crate::wire::{put_field256, put_u32, SectionReader};
use marith::layout::{Layout, SegId};
use mfield::tower256::F256 as F;
use mhash::{dom, Transcript};
use mmem::twist::TwistTrace;

const MAGIC: &[u8; 8] = b"A1R25601";
const MAX_LOG_T: usize = 24;

/// Explicit Mosaic component identity. The PCS adapter must check the index
/// and local dimension against its verifier-derived layout. Segment codes
/// alone are ambiguous when a segment has repeated subcube widths.
pub const EXACT_COMPONENT: u32 = 0x8000_0000;

#[derive(Clone, Debug)]
pub struct A1Proof {
    pub log_t: u32,
    pub prior: F,
    /// Exact source-subcube evaluations, in ascending A1 bit order.
    pub source_values: Vec<F>,
    pub rounds: Vec<[F; 5]>,
    /// LT, low write selector, high write selector, compressed increment.
    pub finals: [F; 4],
}

struct SourceBlock {
    component: usize,
    first: usize,
    width_log: usize,
    scale: F,
    point: Vec<F>,
}

fn unit(i: usize, n: usize) -> Vec<F> {
    (0..n)
        .map(|b| if i >> b & 1 == 0 { F::ZERO } else { F::ONE })
        .collect()
}

// Split the unaligned Alu slice into cubes aligned in BOTH its own 64-bit
// coordinate and the committed segment's coordinate. No duplicated wrapper
// is committed: each evaluation cites an existing Alu subcube directly.
fn source_blocks(layout: &Layout, q: &[F], r: &[F]) -> Vec<SourceBlock> {
    let start = layout.col_base(SegId::Alu) + marith::visa::alu_bits::EC_A1 as u64;
    let cubes = layout.seg_subcubes();
    let mut blocks = Vec::new();
    let mut first = 0usize;
    while first < 64 {
        let col = start + first as u64;
        let (component, cube) = cubes
            .iter()
            .enumerate()
            .find(|(_, c)| {
                c.id == Some(SegId::Alu) && col >= c.start && col < c.start + (1 << c.log_len)
            })
            .expect("EC_A1 in Alu");
        let local = (col - cube.start) as usize;
        let mut k = 0;
        while k < 6 && k < cube.log_len as usize {
            let size = 1usize << (k + 1);
            if first % size != 0
                || local % size != 0
                || first + size > 64
                || local + size > 1usize << cube.log_len
            {
                break;
            }
            k += 1;
        }
        let mut point = q[..k].to_vec();
        point.extend(unit(local >> k, cube.log_len as usize - k));
        point.extend_from_slice(r);
        let scale = q[k..].iter().enumerate().fold(F::ONE, |a, (b, &x)| {
            a.mul(if first >> (b + k) & 1 == 0 {
                F::ONE.add(x)
            } else {
                x
            })
        });
        blocks.push(SourceBlock {
            component,
            first,
            width_log: k,
            scale,
            point,
        });
        first += 1 << k;
    }
    blocks
}

fn begin(tr: &mut Transcript, layout: &Layout, n: usize) -> Result<(Vec<F>, Vec<F>), String> {
    if n > MAX_LOG_T || layout.log_t as usize != n {
        return Err("A1 trace geometry".into());
    }
    tr.absorb_bytes(dom::TWIST, b"Magnetar/ECALL/A1/full64/prefix/v1");
    tr.absorb_u32(dom::TWIST, n as u32);
    let q = (0..6).map(|_| tr.challenge_field256(dom::TWIST)).collect();
    let r = (0..n).map(|_| tr.challenge_field256(dom::TWIST)).collect();
    Ok((q, r))
}

fn absorb_sources(tr: &mut Transcript, prior: F, sources: &[F]) {
    tr.absorb_field256(dom::TWIST, prior);
    for &v in sources {
        tr.absorb_field256(dom::TWIST, v);
    }
}

fn instance(n: usize, prior: F, tables: [Vec<F>; 4]) -> SumcheckInstance {
    SumcheckInstance {
        num_vars: n,
        claim: prior,
        products: vec![Product {
            factors: tables
                .into_iter()
                .enumerate()
                .map(|(id, vals)| {
                    Factor::Table(TableFactor {
                        id,
                        vars: (0..n).collect(),
                        vals,
                    })
                })
                .collect(),
        }],
    }
}

fn claims(
    blocks: &[SourceBlock],
    sources: &[F],
    q: &[F],
    rho: &[F],
    finals: &[F; 4],
) -> Vec<StageClaim> {
    let mut out: Vec<_> = blocks
        .iter()
        .zip(sources)
        .map(|(b, &value)| StageClaim {
            code: EXACT_COMPONENT | b.component as u32,
            point: b.point.clone(),
            value,
        })
        .collect();
    for (code, mut point, value) in [
        (AUX_OH_RD, unit(3, 3), finals[1]),
        (AUX_OH_RD + 1, unit(1, 3), finals[2]),
        (AUX_INC_REGS, q.to_vec(), finals[3]),
    ] {
        point.extend_from_slice(rho);
        out.push(StageClaim { code, point, value });
    }
    out
}

/// The caller supplies the actual EC_A1 columns and existing register write
/// trace, after cm_G was fixed. The output contains no fresh commitments.
pub fn prove(
    tr: &mut Transcript,
    layout: &Layout,
    a1: &[u64],
    regs: &TwistTrace,
) -> Result<(A1Proof, Vec<StageClaim>), String> {
    let n = regs.n;
    if n > MAX_LOG_T
        || regs.a != 6
        || a1.len() != 1usize << n
        || regs.write_addrs.len() != a1.len()
        || regs.incs.len() != a1.len()
        || regs.write_addrs.iter().any(|&a| a >= 64)
        || regs.m0.get(11).copied().unwrap_or(0) != 0
    {
        return Err("A1 register witness geometry/initializer".into());
    }
    let (q, r) = begin(tr, layout, n)?;
    let blocks = source_blocks(layout, &q, &r);
    let er = eq_table(&r);
    let sources: Vec<F> = blocks
        .iter()
        .map(|b| {
            let weights = eq_table(&q[..b.width_log]);
            a1.iter().zip(&er).fold(F::ZERO, |acc, (&word, &ej)| {
                let v = weights.iter().enumerate().fold(F::ZERO, |v, (i, &w)| {
                    if word >> (b.first + i) & 1 == 1 {
                        v.add(w)
                    } else {
                        v
                    }
                });
                acc.add(ej.mul(v))
            })
        })
        .collect();
    let prior = blocks
        .iter()
        .zip(&sources)
        .fold(F::ZERO, |v, (b, &s)| v.add(b.scale.mul(s)));
    absorb_sources(tr, prior, &sources);
    // LT(s,r) is the strict suffix of eq(r,j), computed once in O(T).
    let mut suffix = F::ZERO;
    let mut lt = vec![F::ZERO; a1.len()];
    for j in (0..a1.len()).rev() {
        lt[j] = suffix;
        suffix = suffix.add(er[j]);
    }
    let selector = |shift: usize, index: usize| {
        regs.write_addrs
            .iter()
            .map(|&a| {
                if (a >> shift) & 7 == index {
                    F::ONE
                } else {
                    F::ZERO
                }
            })
            .collect::<Vec<_>>()
    };
    let weights = col_weights(&q);
    let inc =
        regs.incs
            .iter()
            .map(|&word| {
                weights.iter().enumerate().fold(F::ZERO, |v, (i, &w)| {
                    if word >> i & 1 == 1 {
                        v.add(w)
                    } else {
                        v
                    }
                })
            })
            .collect();
    let sc = sc_prove_bound(
        tr,
        dom::TWIST,
        &instance(n, prior, [lt, selector(0, 3), selector(3, 1), inc]),
    );
    let rounds = sc
        .sc
        .rounds
        .iter()
        .map(|m| {
            let mut out = [F::ZERO; 5];
            out[..m.0.len()].copy_from_slice(&m.0);
            out
        })
        .collect();
    let finals = [sc.claim(0)?, sc.claim(1)?, sc.claim(2)?, sc.claim(3)?];
    let output_claims = claims(&blocks, &sources, &q, &sc.rho, &finals);
    Ok((
        A1Proof {
            log_t: n as u32,
            prior,
            source_values: sources,
            rounds,
            finals,
        },
        output_claims,
    ))
}

/// Verifies the reduction only. Acceptance additionally requires ALL returned
/// claims to be discharged by the surrounding common PCS.
pub fn verify(
    tr: &mut Transcript,
    layout: &Layout,
    proof: &A1Proof,
) -> Result<Vec<StageClaim>, String> {
    let n = proof.log_t as usize;
    let (q, r) = begin(tr, layout, n)?;
    let blocks = source_blocks(layout, &q, &r);
    if proof.source_values.len() != blocks.len() || proof.rounds.len() != n {
        return Err("A1 source/round inventory".into());
    }
    let prior = blocks
        .iter()
        .zip(&proof.source_values)
        .fold(F::ZERO, |v, (b, &s)| v.add(b.scale.mul(s)));
    if prior != proof.prior {
        return Err("A1 source compression".into());
    }
    absorb_sources(tr, prior, &proof.source_values);
    let sc = SumcheckProof {
        rounds: proof.rounds.iter().map(|v| RoundMsg(v.to_vec())).collect(),
        claims: proof
            .finals
            .iter()
            .enumerate()
            .map(|(id, &value)| TableClaim { id, value })
            .collect(),
    };
    let rho = sc_verify_bound(
        tr,
        dom::TWIST,
        &instance(n, prior, std::array::from_fn(|_| Vec::new())),
        &sc,
    )?;
    if proof.finals[0] != lt_mle(&rho, &r) {
        return Err("A1 public strict-prefix kernel".into());
    }
    Ok(claims(
        &blocks,
        &proof.source_values,
        &q,
        &rho,
        &proof.finals,
    ))
}

impl A1Proof {
    /// Fixed-width F256 messages; no echoed challenges or omitted terminals.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        put_u32(&mut out, self.log_t);
        put_u32(&mut out, self.source_values.len() as u32);
        put_field256(&mut out, self.prior);
        for &v in &self.source_values {
            put_field256(&mut out, v);
        }
        for r in &self.rounds {
            for &v in r {
                put_field256(&mut out, v);
            }
        }
        for &v in &self.finals {
            put_field256(&mut out, v);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8], layout: &Layout) -> Result<Self, String> {
        let mut sr = SectionReader::new(bytes);
        let err = |e: crate::wire::WireError| e.to_string();
        if sr.take(8).map_err(err)? != MAGIC {
            return Err("A1 wire version".into());
        }
        let log_t = sr.u32().map_err(err)?;
        let count = sr.u32().map_err(err)? as usize;
        if log_t as usize > MAX_LOG_T || log_t != layout.log_t {
            return Err("A1 wire geometry".into());
        }
        let expected_count =
            source_blocks(layout, &[F::ZERO; 6], &vec![F::ZERO; log_t as usize]).len();
        if count != expected_count || bytes.len() != 176 + 32 * count + 160 * log_t as usize {
            return Err("A1 wire inventory/length".into());
        }
        let prior = sr.field256().map_err(err)?;
        let source_values = sr.fields256(count).map_err(err)?;
        let mut rounds = Vec::with_capacity(log_t as usize);
        for _ in 0..log_t {
            let v = sr.fields256(5).map_err(err)?;
            rounds.push(v.try_into().unwrap());
        }
        let finals = sr.fields256(4).map_err(err)?.try_into().unwrap();
        Ok(Self {
            log_t,
            prior,
            source_values,
            rounds,
            finals,
        })
    }
}

/// Composite register section for C3 activation. Its version marker requires
/// both the existing register argument and this third-read argument.
pub fn register_section(regs: &crate::memwire256::TwistStageProof, a1: &A1Proof) -> Vec<u8> {
    let first = crate::memwire256::twist_stage_to_bytes(regs);
    let second = a1.to_bytes();
    let mut out = b"RGA1v001".to_vec();
    put_u32(&mut out, first.len() as u32);
    out.extend_from_slice(&first);
    put_u32(&mut out, second.len() as u32);
    out.extend_from_slice(&second);
    out
}

pub fn split_register_section<'a>(
    bytes: &'a [u8],
    layout: &Layout,
) -> Result<(&'a [u8], A1Proof), String> {
    let mut sr = SectionReader::new(bytes);
    let err = |e: crate::wire::WireError| e.to_string();
    if sr.take(8).map_err(err)? != b"RGA1v001" {
        return Err("A1 register section version".into());
    }
    let first = sr.byte_blob().map_err(err)?;
    let second = sr.byte_blob().map_err(err)?;
    if !sr.done() || first.is_empty() {
        return Err("A1 register section length".into());
    }
    Ok((first, A1Proof::from_bytes(second, layout)?))
}
