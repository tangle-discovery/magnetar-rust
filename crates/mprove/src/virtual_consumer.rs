//! Verifier-owned claim routing for the uncommitted consumer construction.
//!
//! This is inventory/coordinate plumbing, NOT algebraic discharge. Removing
//! a group with `take` is legal only when the caller runs that owner's real
//! reduction and authenticates its residual claims. No new C3 mode is
//! activated by this module. Unknown virtual, late, missing or malformed requests
//! fail instead of falling back to a commitment of the virtual segment.

use crate::virtual_batch::Component;
use marith::layout::{Layout, SegId};
use mfield::tower256::F256 as F;
use mpoly::{PolyId, VirtualClaim};
use msumcheck::BitTab;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    Shift,
    Registers,
    Ram,
    Bytecode,
    State,
}
impl Owner {
    /// Shift source requests must precede the register consumer, whose
    /// bytecode-index residuals must precede the bytecode consumer.
    pub const ORDER: [Self; 5] = [
        Self::Shift,
        Self::Registers,
        Self::Ram,
        Self::Bytecode,
        Self::State,
    ];
    fn index(self) -> usize {
        Self::ORDER.iter().position(|x| *x == self).unwrap()
    }
}

pub fn owner(segment: SegId) -> Result<Option<Owner>, String> {
    use SegId::*;
    Ok(match segment {
        ShiftOut => Some(Owner::Shift),
        Rs1v | Rs2v | Rdv => Some(Owner::Registers),
        RamR | RamWa | RamWv => Some(Owner::Ram),
        Pc | Fetch => Some(Owner::Bytecode),
        StateIn | StateOut => Some(Owner::State),
        Alu | Flags | StoreCopy | LowBits | Tape | IncState => None,
        _ => return Err("virtual consumer has no policy for this segment".into()),
    })
}

pub type StageClaim = (u32, Vec<F>, F);

/// Exact full-layout identity for one absolute arithmetic column. Used by
/// owner adapters; the receiving inventory decides whether it is virtual.
pub fn column_claim(
    layout: &Layout,
    column: u32,
    row: &[F],
    value: F,
) -> Result<StageClaim, String> {
    if row.len() != layout.log_t as usize {
        return Err("virtual column cycle dimensions".into());
    }
    let (i, cube) = layout
        .seg_subcubes()
        .into_iter()
        .enumerate()
        .find(|(_, c)| column as u64 >= c.start && (column as u64) < c.start + (1u64 << c.log_len))
        .ok_or("virtual column outside full layout")?;
    let offset = column as u64 - cube.start;
    let mut point: Vec<_> = (0..cube.log_len)
        .map(|b| {
            if offset >> b & 1 == 0 {
                F::ZERO
            } else {
                F::ONE
            }
        })
        .collect();
    point.extend_from_slice(row);
    Ok((crate::ecall_a1::EXACT_COMPONENT | i as u32, point, value))
}

pub struct Inventory {
    layout: Layout,
    pending: [Vec<VirtualClaim>; 5],
    closed: [bool; 5],
    /// Direct VS subcube claims retain exact layout order, including
    /// repeated ids on decomposed Alu/Flags components.
    pub direct_vs: Vec<VirtualClaim>,
    direct_vs_indices: Vec<usize>,
    /// Direct stage queries retain their column-first PCS point order.
    pub direct_stage: Vec<StageClaim>,
}

impl Inventory {
    /// `claims` is the COMPLETE output of successful VS verification, not
    /// a prover-selected subset. Exact subcube order and shape are checked.
    pub fn from_vs(a_rom: u32, log_t: u32, claims: &[VirtualClaim]) -> Result<Self, String> {
        if log_t > 24 || !(1..=30).contains(&a_rom) {
            return Err("virtual consumer trace geometry".into());
        }
        let layout = Layout::new(a_rom, 30, log_t);
        let subcubes = layout.seg_subcubes();
        if claims.len() != subcubes.len() {
            return Err("virtual consumer VS inventory is incomplete".into());
        }
        let mut out = Self {
            layout,
            pending: std::array::from_fn(|_| Vec::new()),
            closed: [false; 5],
            direct_vs: Vec::new(),
            direct_vs_indices: Vec::new(),
            direct_stage: Vec::new(),
        };
        for (index, (claim, subcube)) in claims.iter().zip(subcubes).enumerate() {
            let segment = subcube
                .id
                .ok_or("virtual consumer padding listed as real segment")?;
            if claim.poly != PolyId::Segment(segment.code())
                || claim.point.len() != log_t as usize + subcube.log_len as usize
            {
                return Err("virtual consumer VS subcube identity or dimensions".into());
            }
            if let Some(own) = owner(segment)? {
                // Every current virtual segment must occupy one whole
                // public cube. Never map a decomposed segment by id alone.
                if subcube.start != out.layout.col_base(segment)
                    || 1u64 << subcube.log_len != out.layout.alloc_width(segment) as u64
                {
                    return Err("virtual consumer requires an exact whole segment subcube".into());
                }
                out.pending[own.index()].push(claim.clone());
            } else {
                out.direct_vs.push(claim.clone());
                out.direct_vs_indices.push(index);
            }
        }
        Ok(out)
    }

    /// Stage queries on real segments are column-first. Auxiliaries use
    /// their own existing PCS coordinate convention and pass through.
    pub fn add_stage(&mut self, mut claim: StageClaim) -> Result<(), String> {
        if claim.0 & crate::ecall_a1::EXACT_COMPONENT != 0 {
            let index = (claim.0 & !crate::ecall_a1::EXACT_COMPONENT) as usize;
            let cubes = self.layout.seg_subcubes();
            let cube = cubes
                .get(index)
                .ok_or("virtual consumer exact component index")?;
            if claim.1.len() != cube.log_len as usize + self.layout.log_t as usize {
                return Err("virtual consumer exact component dimensions".into());
            }
            let segment = cube.id.ok_or("virtual consumer exact padding component")?;
            if owner(segment)?.is_none() {
                // Keep the verifier-owned FULL-layout index. Only DirectLayout
                // may remap it, after checking the target is actually direct.
                self.direct_stage.push(claim);
                return Ok(());
            }
            if cube.start != self.layout.col_base(segment)
                || 1u64 << cube.log_len != self.layout.alloc_width(segment) as u64
            {
                return Err("virtual consumer exact partial virtual component".into());
            }
            claim.0 = segment.code();
        }
        let Some(segment) = SegId::from_code(claim.0) else {
            if claim.0 < 100 {
                return Err("virtual consumer unknown component code".into());
            }
            self.direct_stage.push(claim);
            return Ok(());
        };
        if let Some(own) = owner(segment)? {
            if self.closed[own.index()] {
                return Err("virtual request arrived after its owner closed".into());
            }
            let columns = self.layout.alloc_width(segment).trailing_zeros() as usize;
            let rows = self.layout.log_t as usize;
            if claim.1.len() != columns + rows {
                return Err("virtual stage request dimensions".into());
            }
            let point = claim.1[columns..]
                .iter()
                .chain(&claim.1[..columns])
                .copied()
                .collect();
            self.pending[own.index()].push(VirtualClaim {
                poly: PolyId::Segment(claim.0),
                point,
                value: claim.2,
            });
        } else {
            self.direct_stage.push(claim);
        }
        Ok(())
    }

    /// Returns the full group once. The caller must prove/verify its owner
    /// before passing the resulting direct claims to PCS.
    pub fn take(&mut self, own: Owner) -> Result<(Vec<Component>, Vec<VirtualClaim>), String> {
        if self.closed[own.index()] {
            return Err("virtual owner already consumed".into());
        }
        self.closed[own.index()] = true;
        let requests = std::mem::take(&mut self.pending[own.index()]);
        let mut components = Vec::new();
        for request in &requests {
            if !components.iter().any(|c: &Component| c.id == request.poly) {
                components.push(Component {
                    id: request.poly,
                    variables: request.point.len(),
                });
            }
        }
        Ok((components, requests))
    }

    /// Extract only bit-packed source views, in VS order [cycle,column].
    /// No field-valued virtual witness table or commitment is created.
    pub fn packed_tables(
        &self,
        components: &[Component],
        witness: &mspartan::WitnessBits,
    ) -> Result<Vec<Arc<BitTab>>, String> {
        let rows = 1usize << self.layout.log_t;
        if witness.rows() != rows {
            return Err("virtual source witness row count".into());
        }
        let mut tables = Vec::with_capacity(components.len());
        for component in components {
            let PolyId::Segment(code) = component.id else {
                return Err("virtual source is not a segment".into());
            };
            let segment = SegId::from_code(code).ok_or("virtual source unknown segment")?;
            if owner(segment)?.is_none() {
                return Err("direct segment requested as virtual source".into());
            }
            let columns = self.layout.alloc_width(segment) as usize;
            let base = self.layout.col_base(segment) as usize;
            if component.variables != self.layout.log_t as usize + columns.trailing_zeros() as usize
                || witness.w_vars() < base + columns
            {
                return Err("virtual source witness column dimensions".into());
            }
            let mut table = BitTab::zeroed(rows * columns);
            for col in 0..columns {
                for row in 0..rows {
                    if witness.bit(row, base + col) == 1 {
                        table.set_bit(row | (col << self.layout.log_t));
                    }
                }
            }
            tables.push(Arc::new(table));
        }
        Ok(tables)
    }

    /// Inventory completeness only; this cannot replace any owner proof.
    pub fn finish(self) -> Result<(Vec<VirtualClaim>, Vec<StageClaim>), String> {
        if self.closed.iter().any(|c| !*c) || self.pending.iter().any(|g| !g.is_empty()) {
            return Err("virtual consumer still has an unprocessed owner".into());
        }
        Ok((self.direct_vs, self.direct_stage))
    }

    /// Complete direct obligations with explicit FULL-layout indices. The
    /// verifier derives every index from the original VS inventory; repeated
    /// Alu subcubes are never recovered by segment code or width alone.
    pub fn finish_exact(self) -> Result<Vec<StageClaim>, String> {
        if self.closed.iter().any(|c| !*c) || self.pending.iter().any(|g| !g.is_empty()) {
            return Err("virtual consumer still has an unprocessed owner".into());
        }
        let n = self.layout.log_t as usize;
        let mut direct: Vec<_> = self
            .direct_vs
            .into_iter()
            .zip(self.direct_vs_indices)
            .map(|(c, i)| {
                (
                    crate::ecall_a1::EXACT_COMPONENT | i as u32,
                    c.point[n..].iter().chain(&c.point[..n]).copied().collect(),
                    c.value,
                )
            })
            .collect();
        direct.extend(self.direct_stage);
        Ok(direct)
    }
}
