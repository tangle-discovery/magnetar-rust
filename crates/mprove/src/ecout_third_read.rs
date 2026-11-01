//! Fixed register-11 pre-state read, reduced to the EXISTING register G tables.
//!
//! A1_b(t) = sum_{s<t} WA_lo(11_lo,s) WA_hi(11_hi,s) IncRegs_b(s).
//! Register 11 starts at zero. This adds no address table, increment table,
//! VM instruction, retirement or commitment. A64 CPU-column evaluations and
//! three existing register-component evaluations must all enter common PCS.
//! Returning these leaves is a reduction, never a standalone accept decision.

use crate::memshape256::lt_mle;
use crate::memstages::{ScProof, TsBridge};
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mpcs::mosaic::MosaicLayout;
use mspartan::WitnessBits;
use msumcheck::{BitTab, CFactor};
use std::sync::Arc;

const A1_REGISTER: usize = 11;
const TAG: &[u8] = b"Magnetar/ECOUT/fixed-register11/F256/v1";

#[derive(Clone)]
pub struct ReadProof {
    pub a1_values: Vec<F256>,
    pub sumcheck: ScProof,
}

/// Explicit index is necessary: Alu can have two subcubes of the same width.
/// The verifier reconstructs this index; it is never read from the proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GLeaf {
    pub component: usize,
    pub code: u32,
    pub point: Vec<F256>,
    pub value: F256,
}

pub struct PendingRead {
    pub cm_g: [u8; 32],
    pub cycle_point: Vec<F256>,
    pub bit_point: Vec<F256>,
    pub history_point: Vec<F256>,
    pub leaves: Vec<GLeaf>,
}

impl PendingRead {
    /// Input for the shared Mosaic batch, after this reduction is verified.
    /// Root must append these explicit indices; code/length first-match is unsafe.
    pub fn component_claims(&self) -> Vec<(usize, Vec<F256>, F256)> {
        self.leaves
            .iter()
            .map(|c| (c.component, c.point.clone(), c.value))
            .collect()
    }
}

fn geometry(layout: &marith::layout::Layout) -> Result<usize, String> {
    let n = layout.log_t as usize;
    if n > 24 || n == 0 {
        return Err("unsupported ECOUT witness geometry".into());
    }
    Ok(n)
}

struct Recording<'a> {
    ts: &'a mut Transcript,
    point: Vec<F256>,
}
impl msumcheck::ChallengeSource for Recording<'_> {
    fn absorb_bytes(&mut self, d: u32, b: &[u8]) {
        self.ts.absorb_bytes(d, b);
    }
    fn challenge_field(&mut self, d: u32) -> K {
        self.ts.challenge_field(d)
    }
    fn challenge_field256(&mut self, d: u32) -> F256 {
        let r = self.ts.challenge_field256(d);
        self.point.push(r);
        r
    }
}

fn prefix(
    ts: &mut Transcript,
    root: &[u8; 32],
    layout: &marith::layout::Layout,
) -> Result<Vec<F256>, String> {
    let n = geometry(layout)?;
    ts.absorb_bytes(dom::TWIST, TAG);
    ts.absorb_bytes(dom::TWIST, root);
    ts.absorb_u32(dom::TWIST, n as u32);
    ts.absorb_u32(dom::TWIST, layout.a_rom);
    ts.absorb_u32(dom::TWIST, layout.a_ram);
    ts.absorb_bytes(dom::TWIST, &layout.total_cols().to_le_bytes());
    let cols = marith::cols::Cols::new(layout.clone());
    ts.absorb_u32(dom::TWIST, cols.a(marith::visa::alu_bits::EC_A1, 0));
    ts.absorb_u32(dom::TWIST, A1_REGISTER as u32);
    Ok((0..n).map(|_| ts.challenge_field256(dom::TWIST)).collect())
}

fn bit_weights(ts: &mut Transcript, values: &[F256]) -> Result<Vec<F256>, String> {
    if values.len() != 64 {
        return Err("ECOUT needs all 64 a1 evaluations".into());
    }
    for &v in values {
        ts.absorb_field256(dom::TWIST, v);
    }
    Ok((0..6).map(|_| ts.challenge_field256(dom::TWIST)).collect())
}

fn unique_aux(codes: &[u32], ml: &MosaicLayout, code: u32, len: usize) -> Result<usize, String> {
    if codes.len() != ml.n_components() {
        return Err("ECOUT mosaic inventory mismatch".into());
    }
    let candidates: Vec<_> = codes
        .iter()
        .enumerate()
        .filter(|&(i, c)| *c == code && ml.log_len(i) == len)
        .map(|(i, _)| i)
        .collect();
    if candidates.len() != 1 {
        return Err(format!("ECOUT component {code}/{len} absent or aliased"));
    }
    Ok(candidates[0])
}

fn leaves(
    layout: &marith::layout::Layout,
    ml: &MosaicLayout,
    codes: &[u32],
    r: &[F256],
    q: &[F256],
    rho: &[F256],
    values: &[F256],
    finals: &[F256],
) -> Result<Vec<GLeaf>, String> {
    use marith::layout::SegId;
    if finals.len() != 4 || values.len() != 64 {
        return Err("ECOUT final inventory".into());
    }
    let n = geometry(layout)?;
    if r.len() != n || rho.len() != n || q.len() != 6 {
        return Err("ECOUT point geometry".into());
    }
    let cols = marith::cols::Cols::new(layout.clone());
    let subcubes = layout.seg_subcubes();
    let mut out = Vec::with_capacity(67);
    for (bit, &value) in values.iter().enumerate() {
        let col = cols.a(marith::visa::alu_bits::EC_A1, bit as u32) as u64;
        let matches: Vec<_> = subcubes
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                s.id == Some(SegId::Alu) && col >= s.start && col < s.start + (1u64 << s.log_len)
            })
            .collect();
        if matches.len() != 1 {
            return Err("ECOUT CPU column has no unique physical subcube".into());
        }
        let (component, cube) = matches[0];
        if component >= codes.len()
            || codes[component] != SegId::Alu.code()
            || ml.log_len(component) != n + cube.log_len as usize
        {
            return Err("ECOUT CPU physical subcube differs from common G".into());
        }
        let offset = col - cube.start;
        let mut point: Vec<_> = (0..cube.log_len)
            .map(|k| F256::from_k(K(((offset >> k) & 1) as u128)))
            .collect();
        point.extend_from_slice(r);
        out.push(GLeaf {
            component,
            code: SegId::Alu.code(),
            point,
            value,
        });
    }
    for chunk in 0..2 {
        let code = crate::memwire256::AUX_OH_RD + chunk as u32;
        let component = unique_aux(codes, ml, code, n + 3)?;
        let selector = (A1_REGISTER >> (3 * chunk)) & 7;
        let mut point: Vec<_> = (0..3)
            .map(|k| F256::from_k(K(((selector >> k) & 1) as u128)))
            .collect();
        point.extend_from_slice(rho);
        out.push(GLeaf {
            component,
            code,
            point,
            value: finals[1 + chunk],
        });
    }
    let code = crate::memwire256::AUX_INC_REGS;
    let component = unique_aux(codes, ml, code, n + 6)?;
    let mut point = q.to_vec();
    point.extend_from_slice(rho);
    out.push(GLeaf {
        component,
        code,
        point,
        value: finals[3],
    });
    Ok(out)
}

/// Prover table inputs are the already prepared, challenge-independent register
/// auxiliaries. The verifier receives no trace or tables, only root/layout/proof.
pub fn prove(
    ts: &mut Transcript,
    root: &[u8; 32],
    layout: &marith::layout::Layout,
    w: &WitnessBits,
    regs_aux: &[(u32, BitTab)],
    ml: &MosaicLayout,
    codes: &[u32],
) -> Result<(ReadProof, PendingRead), String> {
    let n = geometry(layout)?;
    let t = 1usize << n;
    if w.rows() != t {
        return Err("ECOUT CPU rows".into());
    }
    let r = prefix(ts, root, layout)?;
    let eq_r = mpoly::eq_table256(&r);
    let cols = marith::cols::Cols::new(layout.clone());
    let mut values = vec![F256::ZERO; 64];
    for bit in 0..64 {
        let c = cols.a(marith::visa::alu_bits::EC_A1, bit as u32) as usize;
        for (u, &e) in eq_r.iter().enumerate() {
            if w.bit_padded(u, c) == 1 {
                values[bit] = values[bit].add(e);
            }
        }
    }
    let q = bit_weights(ts, &values)?;
    let eq_q = mpoly::eq_table256(&q);
    let table = |code: u32, bits: usize| -> Result<&BitTab, String> {
        let found: Vec<_> = regs_aux
            .iter()
            .filter(|(c, b)| *c == code && b.bits == bits)
            .map(|(_, b)| b)
            .collect();
        if found.len() != 1 {
            return Err(format!("ECOUT missing/aliased prover auxiliary {code}"));
        }
        Ok(found[0])
    };
    let mut factors: Vec<Vec<F256>> = vec![vec![F256::ZERO; t]; 4];
    for u in 0..t {
        let at: Vec<_> = (0..n)
            .map(|b| F256::from_k(K(((u >> b) & 1) as u128)))
            .collect();
        factors[0][u] = lt_mle(&at, &r);
    }
    for chunk in 0..2 {
        let src = table(crate::memwire256::AUX_OH_RD + chunk as u32, t * 8)?;
        let selector = (A1_REGISTER >> (3 * chunk)) & 7;
        for u in 0..t {
            factors[1 + chunk][u] = F256::from_k(K(src.bit(selector + (u << 3)) as u128));
        }
    }
    let inc = table(crate::memwire256::AUX_INC_REGS, t * 64)?;
    for u in 0..t {
        for bit in 0..64 {
            if inc.bit(bit + (u << 6)) {
                factors[3][u] = factors[3][u].add(eq_q[bit]);
            }
        }
    }
    let pos: Vec<_> = (0..n).collect();
    let product: Vec<_> = factors
        .into_iter()
        .map(|src| CFactor::Tab {
            src: Arc::new(src),
            pos: pos.clone(),
        })
        .collect();
    let mut recorder = Recording {
        ts,
        point: Vec::new(),
    };
    let (rounds, finals) = msumcheck::prove_compact(
        vec![product],
        n,
        &mut recorder,
        dom::TWIST,
        msumcheck::engine_threads(),
    )
    .map_err(|e| format!("ECOUT prove: {e:?}"))?;
    let proof = ReadProof {
        a1_values: values,
        sumcheck: ScProof {
            rounds,
            finals: finals.into_iter().flatten().collect(),
        },
    };
    if recorder.point.len() != n {
        return Err("ECOUT noncanonical challenge stream".into());
    }
    let out = leaves(
        layout,
        ml,
        codes,
        &r,
        &q,
        &recorder.point,
        &proof.a1_values,
        &proof.sumcheck.finals,
    )?;
    let pending = PendingRead {
        cm_g: *root,
        cycle_point: r,
        bit_point: q,
        history_point: recorder.point,
        leaves: out,
    };
    Ok((proof, pending))
}

pub fn verify(
    ts: &mut Transcript,
    root: &[u8; 32],
    layout: &marith::layout::Layout,
    ml: &MosaicLayout,
    codes: &[u32],
    proof: &ReadProof,
) -> Result<PendingRead, String> {
    let n = geometry(layout)?;
    if proof.sumcheck.finals.len() != 4
        || proof.sumcheck.rounds.len() != n
        || proof.sumcheck.rounds.iter().any(|r| r.len() != 5)
    {
        return Err("ECOUT sumcheck framing".into());
    }
    let r = prefix(ts, root, layout)?;
    let q = bit_weights(ts, &proof.a1_values)?;
    let eq_q = mpoly::eq_table256(&q);
    let claimed = proof
        .a1_values
        .iter()
        .zip(eq_q)
        .fold(F256::ZERO, |a, (&v, e)| a.add(v.mul(e)));
    let rebuilt = proof
        .sumcheck
        .finals
        .iter()
        .copied()
        .fold(F256::ONE, |a, v| a.mul(v));
    let rho = msumcheck::verify_sched(
        claimed,
        &proof.sumcheck.rounds,
        &vec![4; n],
        rebuilt,
        &mut TsBridge(ts),
        dom::TWIST,
    )
    .map_err(|e| format!("ECOUT sumcheck: {e:?}"))?;
    if proof.sumcheck.finals[0] != lt_mle(&rho, &r) {
        return Err("ECOUT public LT final differs at exact point".into());
    }
    let out = leaves(
        layout,
        ml,
        codes,
        &r,
        &q,
        &rho,
        &proof.a1_values,
        &proof.sumcheck.finals,
    )?;
    Ok(PendingRead {
        cm_g: *root,
        cycle_point: r,
        bit_point: q,
        history_point: rho,
        leaves: out,
    })
}

pub fn to_bytes(proof: &ReadProof, log_t: usize) -> Result<Vec<u8>, String> {
    if !(1..=24).contains(&log_t)
        || proof.a1_values.len() != 64
        || proof.sumcheck.finals.len() != 4
        || proof.sumcheck.rounds.len() != log_t
        || proof.sumcheck.rounds.iter().any(|r| r.len() != 5)
    {
        return Err("ECOUT wire shape".into());
    }
    let mut out = b"ECA1".to_vec();
    out.extend_from_slice(&(log_t as u32).to_le_bytes());
    for v in proof
        .a1_values
        .iter()
        .chain(proof.sumcheck.rounds.iter().flatten())
        .chain(&proof.sumcheck.finals)
    {
        out.extend_from_slice(&v.canonical_bytes());
    }
    Ok(out)
}

pub fn from_bytes(bytes: &[u8], log_t: usize) -> Result<ReadProof, String> {
    if !(1..=24).contains(&log_t)
        || bytes.len() != 8 + 32 * (64 + 5 * log_t + 4)
        || &bytes[..4] != b"ECA1"
        || u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize != log_t
    {
        return Err("ECOUT wire shape/version".into());
    }
    let fields: Vec<_> = bytes[8..]
        .chunks_exact(32)
        .map(|b| F256::from_canonical_bytes(b.try_into().unwrap()))
        .collect();
    Ok(ReadProof {
        a1_values: fields[..64].to_vec(),
        sumcheck: ScProof {
            rounds: fields[64..64 + 5 * log_t]
                .chunks_exact(5)
                .map(|r| r.to_vec())
                .collect(),
            finals: fields[64 + 5 * log_t..].to_vec(),
        },
    })
}
