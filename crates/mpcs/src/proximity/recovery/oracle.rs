//! Authenticated native row coverage for the PCS extraction interface.
//!
//! An accepted proof reveals only sampled rows. Those rows are NOT a full
//! oracle, even if every path verifies. Coverage stays sparse and recovery is
//! unavailable until every native row is present under the SAME root/shape.
//! This is not an algorithm for obtaining the missing rows, a prefix extractor,
//! or a proof that the recorded fold coordinates have fresh uniform support.

use super::certificate::{self, NearFold, RecoveredOracle};
use crate::{
    commit::{verify_row, LigeritoParams},
    rs::PcsBasis,
};
use mfield::{tower256::F256, K};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleShape {
    mu: u32,
    rate_log: u32,
    column_log: u32,
    fold_variables: usize,
    domain_rows: usize,
    basis: PcsBasis,
}

impl OracleShape {
    /// Level zero contains K entries; recursive levels contain adjacent K
    /// components of E entries, so their physical column log gains ONE bit.
    /// Joint terminal level zero already includes that bit in its parameters.
    pub fn for_level(params: &LigeritoParams, level: usize) -> Result<Self, &'static str> {
        if params.dims.is_empty()
            || params.dims.len() > 36
            || params.dims.iter().any(|&(m, n)| m > 36 || n > 36)
        {
            return Err("oracle coverage: schedule outside native envelope");
        }
        params
            .validate()
            .map_err(|_| "oracle coverage: invalid schedule")?;
        let &(mu, nu) = params
            .dims
            .get(level)
            .ok_or("oracle coverage: missing level")?;
        let column_log = nu
            .checked_add(u32::from(level != 0))
            .ok_or("oracle coverage: column overflow")?;
        let domain_log = mu
            .checked_add(params.log_inv_rate)
            .ok_or("oracle coverage: domain overflow")?;
        if domain_log > 36
            || mu + column_log > 36
            || domain_log >= usize::BITS
            || column_log >= usize::BITS
        {
            return Err("oracle coverage: matrix outside native recovery envelope");
        }
        Ok(Self {
            mu,
            rate_log: params.log_inv_rate,
            column_log,
            fold_variables: nu as usize,
            domain_rows: 1usize << domain_log,
            basis: params.basis,
        })
    }
    pub fn domain_rows(&self) -> usize {
        self.domain_rows
    }
    pub fn row_width(&self) -> usize {
        1usize << self.column_log
    }
    pub fn message_rows(&self) -> usize {
        1usize << self.mu
    }
    pub fn path_depth(&self) -> usize {
        (self.mu + self.rate_log) as usize
    }
    pub fn unique_radius(&self) -> usize {
        (self.domain_rows - self.message_rows()) / 2
    }
    pub fn basis(&self) -> PcsBasis {
        self.basis
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoverageError {
    Geometry,
    RowShape,
    Authentication,
    Conflict,
    Incomplete { observed: usize, required: usize },
    RootMismatch,
    OutsideUniqueRadius,
}

/// A sparse view under one expected root. Repeated valid rows count once;
/// merging independent prefixes does not by itself prove prefix extraction.
pub struct RowCoverage {
    shape: OracleShape,
    root: [u8; 32],
    rows: BTreeMap<usize, Vec<K>>,
}

impl RowCoverage {
    pub fn new(root: [u8; 32], shape: OracleShape) -> Self {
        Self {
            shape,
            root,
            rows: BTreeMap::new(),
        }
    }
    pub fn observed_rows(&self) -> usize {
        self.rows.len()
    }
    pub fn missing_rows(&self) -> usize {
        self.shape.domain_rows - self.rows.len()
    }

    /// `index` must be the verifier's sampled index at the observation seam.
    /// Authentication is checked again when observations are assembled.
    pub fn observe(
        &mut self,
        index: usize,
        row: &[K],
        path: &[[u8; 32]],
    ) -> Result<(), CoverageError> {
        if index >= self.shape.domain_rows
            || row.len() != self.shape.row_width()
            || path.len() != self.shape.path_depth()
        {
            return Err(CoverageError::RowShape);
        }
        if let Some(prior) = self.rows.get(&index) {
            if prior != row {
                return Err(CoverageError::Conflict);
            }
        }
        let bytes: Vec<_> = row.iter().flat_map(|x| x.canonical_bytes()).collect();
        if !verify_row(&self.root, index, &bytes, path) {
            return Err(CoverageError::Authentication);
        }
        self.rows.entry(index).or_insert_with(|| row.to_vec());
        Ok(())
    }

    pub fn extend(&mut self, observation: &OracleObservation) -> Result<(), CoverageError> {
        if self.shape != observation.shape || self.root != observation.root {
            return Err(CoverageError::Geometry);
        }
        for ((&q, row), path) in observation
            .indices
            .iter()
            .zip(&observation.rows)
            .zip(&observation.paths)
        {
            self.observe(q, row, path)?;
        }
        Ok(())
    }

    /// Allocates the full oracle only AFTER complete coverage. A native proof
    /// with S<N cannot reach this branch without further authenticated rows.
    pub fn finish(self) -> Result<FullOracle, CoverageError> {
        if self.rows.len() != self.shape.domain_rows {
            return Err(CoverageError::Incomplete {
                observed: self.rows.len(),
                required: self.shape.domain_rows,
            });
        }
        let rows: Vec<_> = self.rows.into_values().collect();
        if certificate::root(&rows) != self.root {
            return Err(CoverageError::RootMismatch);
        }
        Ok(FullOracle {
            rows,
            root: self.root,
            shape: self.shape,
        })
    }
}

pub struct FullOracle {
    rows: Vec<Vec<K>>,
    root: [u8; 32],
    shape: OracleShape,
}
impl FullOracle {
    pub fn root(&self) -> [u8; 32] {
        self.root
    }
    pub fn rows(&self) -> &[Vec<K>] {
        &self.rows
    }
    pub fn shape(&self) -> &OracleShape {
        &self.shape
    }
    pub fn recover(&self, radius: usize) -> Result<RecoveredOracle<'_>, CoverageError> {
        if radius > self.shape.unique_radius() {
            return Err(CoverageError::OutsideUniqueRadius);
        }
        let recovered = certificate::recover(
            &self.rows,
            self.shape.mu,
            self.shape.rate_log,
            self.shape.basis,
            radius,
        )
        .ok_or(CoverageError::OutsideUniqueRadius)?;
        if recovered.oracle_root() != self.root {
            return Err(CoverageError::RootMismatch);
        }
        // No requirement that recovered.recovered_root() equals this root.
        Ok(recovered)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OracleScope {
    Standalone,
    JointSource(u32),
    JointTerminal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FoldOrigin {
    SuppliedEvaluationPoint,
    VerifiedSumcheckRounds,
}

/// Recorded only by a canonical verifier core. Scope/level/indices/fold point
/// are computed by that verifier. Paths and row contents remain proof data.
pub struct OracleObservation {
    scope: OracleScope,
    level: usize,
    root: [u8; 32],
    shape: OracleShape,
    fold_point: Vec<F256>,
    indices: Vec<usize>,
    rows: Vec<Vec<K>>,
    paths: Vec<Vec<[u8; 32]>>,
}
impl OracleObservation {
    pub fn scope(&self) -> &OracleScope {
        &self.scope
    }
    pub fn level(&self) -> usize {
        self.level
    }
    pub fn root(&self) -> [u8; 32] {
        self.root
    }
    pub fn shape(&self) -> &OracleShape {
        &self.shape
    }
    pub fn fold_point(&self) -> &[F256] {
        &self.fold_point
    }
    /// Provenance of coordinates, NOT a claim of fresh independent uniform
    /// E support in the noninteractive game. Joint terminal level zero includes
    /// the fixed ring-switch pair coordinate in the supplied point.
    pub fn fold_origin(&self) -> FoldOrigin {
        if self.level == 0 {
            FoldOrigin::SuppliedEvaluationPoint
        } else {
            FoldOrigin::VerifiedSumcheckRounds
        }
    }
    pub fn indices(&self) -> &[usize] {
        &self.indices
    }
    pub fn rows(&self) -> &[Vec<K>] {
        &self.rows
    }
    pub fn paths(&self) -> &[Vec<[u8; 32]>] {
        &self.paths
    }
    /// Weights for the ACTUAL physical K columns at this verified fold.
    /// Recursive levels fold E-valued rows: expand each E weight w to
    /// (w,tau*w) for adjacent (lo,hi) components. Joint terminal level zero
    /// already has the pair selector in its supplied point; do not add it twice.
    pub fn native_fold_weights(&self) -> Vec<F256> {
        let weights = mpoly::eq_table256(&self.fold_point);
        if self.level == 0 {
            return weights;
        }
        let tau = F256 {
            lo: K::ZERO,
            hi: K::ONE,
        };
        weights.into_iter().flat_map(|w| [w, tau.mul(w)]).collect()
    }
    /// Connect the SAME authenticated full oracle to the native near-branch
    /// distance certificate at the recorded coordinates. The caller must first
    /// obtain all missing rows; this function supplies no such extraction game.
    pub fn recover_near_fold(
        &self,
        full: &FullOracle,
        radius: usize,
    ) -> Result<NearFold, CoverageError> {
        if self.root != full.root || self.shape != full.shape {
            return Err(CoverageError::Geometry);
        }
        let recovered = full.recover(radius)?;
        recovered
            .fold(&self.native_fold_weights())
            .ok_or(CoverageError::Geometry)
    }
    pub fn coverage(&self) -> Result<RowCoverage, CoverageError> {
        let mut coverage = RowCoverage::new(self.root, self.shape.clone());
        coverage.extend(self)?;
        Ok(coverage)
    }
}

/// Returned by verify_and_record only if the COMPLETE evaluation verifies.
/// It records a finite accepted execution, not an extractor's oracle game.
pub struct VerifiedOracleLog {
    observations: Vec<OracleObservation>,
}
impl VerifiedOracleLog {
    pub(crate) fn new() -> Self {
        Self {
            observations: Vec::new(),
        }
    }
    pub fn observations(&self) -> &[OracleObservation] {
        &self.observations
    }
    pub(crate) fn record(
        &mut self,
        scope: OracleScope,
        params: &LigeritoParams,
        level: usize,
        root: [u8; 32],
        fold_point: &[F256],
        indices: &[usize],
        rows: &[Vec<K>],
        paths: &[Vec<[u8; 32]>],
    ) -> bool {
        let Ok(shape) = OracleShape::for_level(params, level) else {
            return false;
        };
        if fold_point.len() != shape.fold_variables
            || indices.len() != rows.len()
            || indices.len() != paths.len()
            || indices.windows(2).any(|w| w[0] >= w[1])
            || indices.len() != params.queries.min(shape.domain_rows)
        {
            return false;
        }
        let observation = OracleObservation {
            scope,
            level,
            root,
            shape,
            fold_point: fold_point.to_vec(),
            indices: indices.to_vec(),
            rows: rows.to_vec(),
            paths: paths.to_vec(),
        };
        if observation.coverage().is_err() {
            return false;
        }
        self.observations.push(observation);
        true
    }
}

#[cfg(test)]
mod tests;
