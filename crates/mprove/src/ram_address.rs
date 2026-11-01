//! Bind full32 padded RAM port addresses to authenticated execution columns.
//!
//! At Boolean cycle j, real word bits0..28 are gate(j)*SUM[j,3..32],
//! bit29 is 1+gate(j) (inactive sentinel), and bits30/31 are zero.
//! gate is class[LOAD]+class[STORE] for reads and store_en for writes.
//! The address MLE claims come from the existing one-hot bitbind reduction.
//! A random linear combination of all32 bits reduces to a degree3 cycle
//! sumcheck; its source terminals MUST be authenticated by the caller's PCS.
use crate::memwire256::{absorb_flds, challenge_vec, StageClaim};
use crate::wire::{put_field256, put_u32, SectionReader};
use marith::{
    cols::Cols,
    layout::Layout,
    visa::{alu_bits, class},
};
use mfield::tower256::F256 as F;
use mhash::{dom, Transcript};

#[derive(Clone, Debug)]
pub struct PortRequest {
    /// Verifier-derived cycle point of the existing one-hot bitbind.
    pub cycle: Vec<F>,
    /// Its absorbed32 address-bit evaluations, including padding/sentinel.
    pub bits: Vec<F>,
}
#[derive(Clone, Debug)]
pub struct PortProof {
    pub rounds: Vec<[F; 4]>,
    /// SUM bits3..31 followed by gate source column(s).
    pub source: Vec<F>,
}
fn columns(layout: &Layout, write: bool) -> Vec<u32> {
    let c = Cols::new(layout.clone());
    let mut out: Vec<_> = (3..32).map(|b| c.a(alu_bits::SUM, b)).collect();
    if write {
        out.push(c.flags + crate::memwire256::FLAGS_STORE_EN);
    } else {
        out.extend([c.fclass(class::LOAD), c.fclass(class::STORE)]);
    }
    out
}
fn prefix(
    tr: &mut Transcript,
    layout: &Layout,
    request: &PortRequest,
    write: bool,
) -> Result<(Vec<F>, F), String> {
    if layout.a_ram != 32
        || request.bits.len() != 32
        || request.cycle.len() != layout.log_t as usize
        || layout.log_t > 24
    {
        return Err("RAM address source geometry".into());
    }
    tr.absorb_bytes(
        dom::TWIST,
        b"Magnetar/RAM-address-real29-sentinel29/padded32/v1",
    );
    tr.absorb_u32(dom::TWIST, write as u32);
    tr.absorb_u32(dom::TWIST, layout.log_t);
    absorb_flds(tr, dom::TWIST, &request.cycle);
    absorb_flds(tr, dom::TWIST, &request.bits);
    let gamma = challenge_vec(tr, dom::TWIST, 32);
    let claim = gamma
        .iter()
        .zip(&request.bits)
        .fold(F::ZERO, |a, (&g, &b)| a.add(g.mul(b)));
    Ok((gamma, claim))
}
fn eval(cs: &[F], x: F) -> F {
    cs.iter().rev().fold(F::ZERO, |a, &b| a.mul(x).add(b))
}
pub(crate) fn source_claims(
    layout: &Layout,
    cols: &[u32],
    point: &[F],
    values: &[F],
) -> Result<Vec<StageClaim>, String> {
    if cols.len() != values.len() {
        return Err("RAM address source width".into());
    }
    cols.iter()
        .zip(values)
        .map(|(&col, &value)| {
            for sc in layout.seg_subcubes() {
                if let Some(id) = sc.id {
                    if (col as u64) >= sc.start && (col as u64) < sc.start + (1u64 << sc.log_len) {
                        let offset = col as u64 - sc.start;
                        let mut p: Vec<_> = (0..sc.log_len)
                            .map(|b| {
                                if (offset >> b) & 1 == 1 {
                                    F::ONE
                                } else {
                                    F::ZERO
                                }
                            })
                            .collect();
                        p.extend_from_slice(point);
                        return Ok(StageClaim {
                            code: id.code(),
                            point: p,
                            value,
                        });
                    }
                }
            }
            Err("RAM source column outside committed layout".into())
        })
        .collect()
}
/// Returns a reduction and residuals. It never treats a residual as discharged.
pub fn prove(
    tr: &mut Transcript,
    layout: &Layout,
    request: &PortRequest,
    write: bool,
    bit: impl Fn(usize, usize) -> u8,
) -> Result<(PortProof, Vec<StageClaim>), String> {
    let (gamma, claim) = prefix(tr, layout, request, write)?;
    let cols = columns(layout, write);
    let t = 1usize << layout.log_t;
    let mut factors = vec![
        mpoly::eq_table256(&request.cycle),
        vec![F::ZERO; t],
        vec![F::ZERO; t],
    ];
    for j in 0..t {
        factors[1][j] = cols[29..].iter().fold(F::ZERO, |a, &c| {
            a.add(if bit(j, c as usize) & 1 == 1 {
                F::ONE
            } else {
                F::ZERO
            })
        });
        factors[2][j] = (0..29)
            .filter(|&b| bit(j, cols[b] as usize) & 1 == 1)
            .fold(F::ZERO, |a, b| a.add(gamma[b]));
    }
    let initial = (0..t).fold(F::ZERO, |a, j| {
        a.add(
            factors[0][j].mul(
                factors[1][j]
                    .mul(factors[2][j])
                    .add(gamma[29].mul(F::ONE.add(factors[1][j]))),
            ),
        )
    });
    if initial != claim {
        return Err("RAM port address differs from execution source".into());
    }
    let mut rounds = Vec::with_capacity(layout.log_t as usize);
    let mut point = Vec::new();
    for _ in 0..layout.log_t {
        let mut msg = [F::ZERO; 4];
        for j in 0..factors[0].len() / 2 {
            let e = [
                factors[0][2 * j],
                factors[0][2 * j].add(factors[0][2 * j + 1]),
            ];
            let g = [
                factors[1][2 * j],
                factors[1][2 * j].add(factors[1][2 * j + 1]),
            ];
            let v = [
                factors[2][2 * j],
                factors[2][2 * j].add(factors[2][2 * j + 1]),
            ];
            for a in 0..2 {
                for b in 0..2 {
                    for c in 0..2 {
                        msg[a + b + c] = msg[a + b + c].add(e[a].mul(g[b]).mul(v[c]));
                    }
                    msg[a + b] = msg[a + b].add(e[a].mul(g[b]).mul(gamma[29]));
                }
                msg[a] = msg[a].add(e[a].mul(gamma[29]));
            }
        }
        absorb_flds(tr, dom::TWIST, &msg);
        let r = challenge_vec(tr, dom::TWIST, 1)[0];
        point.push(r);
        rounds.push(msg);
        for f in &mut factors {
            mpoly::mle_bind256(f, r);
        }
    }
    let weights = mpoly::eq_table256(&point);
    let source: Vec<F> = cols
        .iter()
        .map(|&c| {
            (0..t)
                .filter(|&j| bit(j, c as usize) & 1 == 1)
                .fold(F::ZERO, |a, j| a.add(weights[j]))
        })
        .collect();
    absorb_flds(tr, dom::TWIST, &source);
    let claims = source_claims(layout, &cols, &point, &source)?;
    Ok((PortProof { rounds, source }, claims))
}
pub fn verify(
    tr: &mut Transcript,
    layout: &Layout,
    request: &PortRequest,
    write: bool,
    proof: &PortProof,
) -> Result<Vec<StageClaim>, String> {
    let (gamma, mut expected) = prefix(tr, layout, request, write)?;
    let cols = columns(layout, write);
    if proof.rounds.len() != layout.log_t as usize || proof.source.len() != cols.len() {
        return Err("RAM port proof dimensions".into());
    }
    let mut point = Vec::new();
    for msg in &proof.rounds {
        absorb_flds(tr, dom::TWIST, msg);
        if msg[0].add(eval(msg, F::ONE)) != expected {
            return Err("RAM port source sumcheck".into());
        }
        let r = challenge_vec(tr, dom::TWIST, 1)[0];
        point.push(r);
        expected = eval(msg, r);
    }
    absorb_flds(tr, dom::TWIST, &proof.source);
    let gate = proof.source[29..].iter().fold(F::ZERO, |a, &b| a.add(b));
    let value = proof.source[..29]
        .iter()
        .zip(&gamma)
        .fold(F::ZERO, |a, (&b, &g)| a.add(b.mul(g)));
    let final_value = mpoly::eq_points256(&request.cycle, &point)
        .mul(gate.mul(value).add(gamma[29].mul(F::ONE.add(gate))));
    if final_value != expected {
        return Err("RAM port source terminal".into());
    }
    source_claims(layout, &cols, &point, &proof.source)
}
pub fn to_bytes(proof: &PortProof) -> Vec<u8> {
    let mut b = Vec::new();
    put_u32(&mut b, proof.rounds.len() as u32);
    put_u32(&mut b, proof.source.len() as u32);
    for msg in &proof.rounds {
        for &v in msg {
            put_field256(&mut b, v);
        }
    }
    for &v in &proof.source {
        put_field256(&mut b, v);
    }
    b
}
pub fn from_bytes(b: &[u8], log_t: usize, write: bool) -> Result<PortProof, String> {
    let width = if write { 30 } else { 31 };
    if log_t > 24 || b.len() != 8 + 32 * (4 * log_t + width) {
        return Err("RAM port codec size".into());
    }
    let mut sr = SectionReader::new(b);
    if sr.u32().map_err(|e| e.to_string())? as usize != log_t
        || sr.u32().map_err(|e| e.to_string())? as usize != width
    {
        return Err("RAM port codec dimensions".into());
    }
    let mut rounds = Vec::new();
    for _ in 0..log_t {
        rounds.push(
            sr.fields256(4)
                .map_err(|e| e.to_string())?
                .try_into()
                .unwrap(),
        );
    }
    let source = sr.fields256(width).map_err(|e| e.to_string())?;
    Ok(PortProof { rounds, source })
}
