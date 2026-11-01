//! Standalone source reduction forbidding stores into immutable PF_X bytes.
//!
//! No C3/key/table activation is made here. The caller must bind ImageKey to
//! canonical input-free preprocessing of the program and authenticate every
//! returned image query in the same total PCS as the direct trace queries.
//! Existing S1 natural-alignment rows are a premise: one store stays inside
//! one aligned eight-byte word. Data EA remains modulo2^32.
use crate::{address_bind, memshape256, memwire256::StageClaim};
use marith::{
    cols::Cols,
    layout::{flags_bits, Layout},
};
use mfield::{tower256::F256 as F, K};
use mhash::{dom, Transcript};
use msumcheck::SumcheckVerifier;
use mvm::elf::Program;

const TRACE_COLUMNS: usize = 35;
const IMAGE_COLUMNS: usize = 65;
const MAGIC: &[u8; 8] = b"HIMG0001";

#[derive(Clone)]
pub struct InstructionImage {
    intervals: Vec<(u32, u32)>,
}
impl InstructionImage {
    /// Inclusive endpoints cover the full PF_X memsz, including partial
    /// instruction tails. ELF validation establishes disjoint segments.
    pub fn from_program(program: &Program) -> Result<Self, String> {
        let mut intervals = Vec::new();
        for &(base, len) in &program.xsegs {
            if len == 0 {
                continue;
            }
            let end = base as u64 + len as u64;
            if end > 1u64 << 32 {
                return Err("instruction image exceeds data address space".into());
            }
            intervals.push((base, (end - 1) as u32));
        }
        intervals.sort_unstable();
        if intervals.len() > 65535 || intervals.windows(2).any(|w| w[0].1 >= w[1].0) {
            return Err("instruction image intervals overlap or exceed ELF header bound".into());
        }
        Ok(Self { intervals })
    }
    pub fn log_slots(&self) -> usize {
        self.intervals
            .len()
            .max(64)
            .next_power_of_two()
            .trailing_zeros() as usize
    }
    /// Record bits: lower32, inclusive upper32, valid1, zero63.
    pub fn bit_table(&self) -> Vec<u8> {
        let mut bits = vec![0; 128usize << self.log_slots()];
        for (i, &(lo, hi)) in self.intervals.iter().enumerate() {
            for b in 0..32 {
                bits[128 * i + b] = ((lo >> b) & 1) as u8;
                bits[128 * i + 32 + b] = ((hi >> b) & 1) as u8;
            }
            bits[128 * i + 64] = 1;
        }
        bits
    }
}

/// VERIFIER input from an approved preprocessing seam, never a proof echo.
#[derive(Clone)]
pub struct ImageKey {
    pub root: [u8; 32],
    pub log_slots: usize,
}
#[derive(Clone)]
pub struct GuardProof {
    pub rounds: Vec<Vec<F>>,
    pub trace_values: Vec<F>,
    pub image_values: Vec<F>,
}
pub struct Residual {
    pub direct: Vec<StageClaim>,
    pub image: Vec<(Vec<F>, F)>,
}

fn columns(layout: &Layout) -> Vec<u32> {
    let c = Cols::new(layout.clone());
    [
        vec![
            c.fl(flags_bits::STORE_EN),
            c.width_mode(0),
            c.width_mode(1),
            c.low_addr(0),
            c.low_addr(1),
            c.low_addr(2),
        ],
        (3..32)
            .map(|b| c.a(marith::visa::alu_bits::SUM, b))
            .collect(),
    ]
    .concat()
}
fn schedule(layout: &Layout, key: &ImageKey) -> Result<Vec<usize>, String> {
    if layout.log_t > 24 || !(6..=16).contains(&key.log_slots) {
        return Err("Harvard guard geometry".into());
    }
    Ok([
        vec![65; layout.log_t as usize],
        vec![4; 3],
        vec![65; key.log_slots],
    ]
    .concat())
}
fn begin(ts: &mut Transcript, layout: &Layout, key: &ImageKey) -> Result<(Vec<F>, Vec<F>), String> {
    schedule(layout, key)?;
    ts.absorb_bytes(dom::TWIST, b"Magnetar/immutable-instruction-store/v1");
    ts.absorb_bytes(dom::TWIST, &key.root);
    msumcheck::absorb_frame(
        ts,
        dom::TWIST,
        b"instruction-image-geometry-v1",
        &[
            layout.a_rom as u64,
            layout.log_t as u64,
            key.log_slots as u64,
        ],
        0,
        &[],
    );
    Ok((
        (0..layout.log_t)
            .map(|_| ts.challenge_field256(dom::TWIST))
            .collect(),
        (0..3).map(|_| ts.challenge_field256(dom::TWIST)).collect(),
    ))
}
fn active(width: &[F], low: &[F], byte: &[F]) -> F {
    let ew = mpoly::eq_table256(width);
    let el = mpoly::eq_table256(low);
    let eb = mpoly::eq_table256(byte);
    let mut sum = F::ZERO;
    for (w, &cw) in ew.iter().enumerate() {
        let size = 1usize << w;
        for (l, &cl) in el.iter().enumerate() {
            if l % size == 0 && l + size <= 8 {
                let selected = eb[l..l + size].iter().fold(F::ZERO, |s, &v| s + v);
                sum = sum + cw * cl * selected;
            }
        }
    }
    sum
}
fn inside(address: &[F], image: &[F]) -> F {
    (F::ONE + memshape256::lt_mle(address, &image[..32]))
        * (F::ONE + memshape256::lt_mle(&image[32..64], address))
        * image[64]
}
fn value(trace: &[F], image: &[F], byte: &[F]) -> F {
    let mut address = byte.to_vec();
    address.extend_from_slice(&trace[6..]);
    trace[0] * active(&trace[1..3], &trace[3..6], byte) * inside(&address, image)
}
fn absorb_finals(ts: &mut Transcript, proof: &GuardProof) {
    msumcheck::absorb_frame(
        ts,
        dom::TWIST,
        b"instruction-image-source-finals-v1",
        &[TRACE_COLUMNS as u64, IMAGE_COLUMNS as u64],
        0,
        &[proof.trace_values.as_slice(), proof.image_values.as_slice()].concat(),
    );
}
fn residual(
    layout: &Layout,
    key: &ImageKey,
    point: &[F],
    proof: &GuardProof,
) -> Result<Residual, String> {
    let n = layout.log_t as usize;
    let direct = address_bind::trace_column_claims(
        layout,
        &columns(layout),
        &point[..n],
        &proof.trace_values,
    )?
    .into_iter()
    .map(|(code, point, value)| StageClaim { code, point, value })
    .collect();
    let image = proof
        .image_values
        .iter()
        .enumerate()
        .map(|(col, &value)| {
            let mut p: Vec<_> = (0..7)
                .map(|b| F::from_k(K(((col >> b) & 1) as u128)))
                .collect();
            p.extend_from_slice(&point[n + 3..]);
            (p, value)
        })
        .collect::<Vec<_>>();
    if image.iter().any(|(p, _)| p.len() != 7 + key.log_slots) {
        return Err("Harvard image source point".into());
    }
    Ok(Residual { direct, image })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Axis {
    Cycle,
    Byte,
    Slot,
    None,
}
struct Tables {
    trace: Vec<Vec<F>>,
    image: Vec<Vec<F>>,
    byte: Vec<Vec<F>>,
    eq_cycle: Vec<F>,
    eq_byte: Vec<F>,
}
fn at(v: &[F], i: usize, bind: bool, z: F) -> F {
    if bind {
        v[2 * i] + z * (v[2 * i] + v[2 * i + 1])
    } else {
        v[i]
    }
}
impl Tables {
    fn sum(&self, axis: Axis, z: F) -> F {
        let nr = self.eq_cycle.len() >> usize::from(axis == Axis::Cycle);
        let nb = self.eq_byte.len() >> usize::from(axis == Axis::Byte);
        let nk = self.image[0].len() >> usize::from(axis == Axis::Slot);
        let mut total = F::ZERO;
        for row in 0..nr {
            let tr: Vec<_> = self
                .trace
                .iter()
                .map(|v| at(v, row, axis == Axis::Cycle, z))
                .collect();
            if tr[0].is_zero() {
                continue;
            }
            let ej = at(&self.eq_cycle, row, axis == Axis::Cycle, z);
            for b in 0..nb {
                let byte: Vec<_> = self
                    .byte
                    .iter()
                    .map(|v| at(v, b, axis == Axis::Byte, z))
                    .collect();
                let eb = at(&self.eq_byte, b, axis == Axis::Byte, z);
                let factor = ej * eb * tr[0] * active(&tr[1..3], &tr[3..6], &byte);
                if factor.is_zero() {
                    continue;
                }
                let mut address = byte;
                address.extend_from_slice(&tr[6..]);
                for slot in 0..nk {
                    if at(&self.image[64], slot, axis == Axis::Slot, z).is_zero() {
                        continue;
                    }
                    let im: Vec<_> = self
                        .image
                        .iter()
                        .map(|v| at(v, slot, axis == Axis::Slot, z))
                        .collect();
                    total = total + factor * inside(&address, &im);
                }
            }
        }
        total
    }
    fn fold(&mut self, axis: Axis, r: F) {
        fn fold(v: &mut Vec<F>, r: F) {
            for i in 0..v.len() / 2 {
                v[i] = v[2 * i] + r * (v[2 * i] + v[2 * i + 1]);
            }
            v.truncate(v.len() / 2);
        }
        match axis {
            Axis::Cycle => {
                for v in &mut self.trace {
                    fold(v, r);
                }
                fold(&mut self.eq_cycle, r);
            }
            Axis::Byte => {
                for v in &mut self.byte {
                    fold(v, r);
                }
                fold(&mut self.eq_byte, r);
            }
            Axis::Slot => {
                for v in &mut self.image {
                    fold(v, r);
                }
            }
            Axis::None => {}
        }
    }
}

/// First correctness construction: explicit bit-column folds, no new
/// primitive or virtual-table commitment. Large-trace cost is unmeasured.
pub fn prove(
    ts: &mut Transcript,
    layout: &Layout,
    rows: &impl address_bind::TraceBits,
    image: &InstructionImage,
    key: &ImageKey,
) -> Result<(GuardProof, Residual), String> {
    let sched = schedule(layout, key)?;
    let n = layout.log_t as usize;
    if rows.rows() != 1usize << n
        || rows.w_vars() != layout.total_cols() as usize
        || image.log_slots() != key.log_slots
    {
        return Err("Harvard guard witness geometry".into());
    }
    let (tau, beta) = begin(ts, layout, key)?;
    let cols = columns(layout);
    let bits = image.bit_table();
    let mut tables = Tables {
        trace: cols
            .iter()
            .map(|&c| {
                (0..rows.rows())
                    .map(|j| F::from_k(K(rows.bit(j, c as usize) as u128)))
                    .collect()
            })
            .collect(),
        image: (0..65)
            .map(|c| {
                (0..1usize << key.log_slots)
                    .map(|k| F::from_k(K(bits[128 * k + c] as u128)))
                    .collect()
            })
            .collect(),
        byte: (0..3)
            .map(|b| {
                (0..8)
                    .map(|k| F::from_k(K(((k >> b) & 1) as u128)))
                    .collect()
            })
            .collect(),
        eq_cycle: mpoly::eq_table256(&tau),
        eq_byte: mpoly::eq_table256(&beta),
    };
    if !tables.sum(Axis::None, F::ZERO).is_zero() {
        return Err("store intersects immutable instruction image".into());
    }
    let mut verifier = SumcheckVerifier::new(F::ZERO, sched.len());
    let mut rounds = Vec::new();
    for (i, &degree) in sched.iter().enumerate() {
        let axis = if i < n {
            Axis::Cycle
        } else if i < n + 3 {
            Axis::Byte
        } else {
            Axis::Slot
        };
        let evals: Vec<_> = (0..=degree)
            .map(|node| tables.sum(axis, F::from_k(K(node as u128))))
            .collect();
        let coefficients = msumcheck::vandermonde_pub(&evals);
        let r = verifier
            .round(ts, dom::TWIST, &coefficients, degree)
            .map_err(|e| e.to_string())?;
        tables.fold(axis, r);
        rounds.push(coefficients);
    }
    let proof = GuardProof {
        rounds,
        trace_values: tables.trace.iter().map(|v| v[0]).collect(),
        image_values: tables.image.iter().map(|v| v[0]).collect(),
    };
    verifier
        .final_check(tables.sum(Axis::None, F::ZERO))
        .map_err(|e| e.to_string())?;
    absorb_finals(ts, &proof);
    let out = residual(layout, key, &verifier.challenges, &proof)?;
    Ok((proof, out))
}
pub fn verify(
    ts: &mut Transcript,
    layout: &Layout,
    key: &ImageKey,
    proof: &GuardProof,
) -> Result<Residual, String> {
    let sched = schedule(layout, key)?;
    if proof.rounds.len() != sched.len()
        || proof.trace_values.len() != 35
        || proof.image_values.len() != 65
    {
        return Err("Harvard guard proof shape".into());
    }
    let (tau, beta) = begin(ts, layout, key)?;
    let mut verifier = SumcheckVerifier::new(F::ZERO, sched.len());
    for (round, &degree) in proof.rounds.iter().zip(&sched) {
        verifier
            .round(ts, dom::TWIST, round, degree)
            .map_err(|e| e.to_string())?;
    }
    let n = layout.log_t as usize;
    let p = &verifier.challenges;
    let final_value = mpoly::eq_points256(&tau, &p[..n])
        * mpoly::eq_points256(&beta, &p[n..n + 3])
        * value(&proof.trace_values, &proof.image_values, &p[n..n + 3]);
    verifier
        .final_check(final_value)
        .map_err(|e| e.to_string())?;
    absorb_finals(ts, proof);
    residual(layout, key, p, proof)
}

pub fn to_bytes(layout: &Layout, key: &ImageKey, proof: &GuardProof) -> Result<Vec<u8>, String> {
    let sched = schedule(layout, key)?;
    if proof.rounds.len() != sched.len()
        || proof.trace_values.len() != 35
        || proof.image_values.len() != 65
        || proof
            .rounds
            .iter()
            .zip(&sched)
            .any(|(r, &d)| r.len() != d + 1)
    {
        return Err("Harvard guard codec shape".into());
    }
    let mut bytes = MAGIC.to_vec();
    for r in &proof.rounds {
        crate::wire::put_fields256(&mut bytes, r);
    }
    crate::wire::put_fields256(&mut bytes, &proof.trace_values);
    crate::wire::put_fields256(&mut bytes, &proof.image_values);
    Ok(bytes)
}
pub fn from_bytes(layout: &Layout, key: &ImageKey, bytes: &[u8]) -> Result<GuardProof, String> {
    let sched = schedule(layout, key)?;
    let count: usize = sched.iter().map(|d| d + 1).sum();
    if bytes.len() != 8 + 32 * (count + 100) {
        return Err("Harvard guard codec length".into());
    }
    let mut reader = crate::wire::SectionReader::new(bytes);
    if reader.take(8).map_err(|e| e.to_string())? != MAGIC {
        return Err("Harvard guard codec version".into());
    }
    let rounds = sched
        .iter()
        .map(|d| reader.fields256(d + 1).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    let trace_values = reader.fields256(35).map_err(|e| e.to_string())?;
    let image_values = reader.fields256(65).map_err(|e| e.to_string())?;
    Ok(GuardProof {
        rounds,
        trace_values,
        image_values,
    })
}
