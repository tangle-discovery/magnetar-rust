//! Proposed authenticated terminal-table consumer. No production integration.
//! The table and target are fixed before the query draw; rows are checked
//! directly, and the remaining inner product is evaluated on that SAME table.
//! This is not a quantum vector-commitment extractor or a Fiat--Shamir theorem.

use mfield::{K, tower256::F256};
use mhash::{Transcript, dom};
use mpcs::{commit::verify_row, rs::{self, PcsBasis}, tower};
use std::collections::BTreeSet;

#[derive(Debug, PartialEq, Eq)]
pub enum TerminalError {
    Geometry,
    AlreadyQueried,
    NotQueried,
    OpeningShape,
    MerkleOpening,
    RowEquality,
    InnerProduct,
}

#[derive(Clone, Copy)]
pub enum RowRepresentation { BaseField, ComponentSplit }

/// Exclusive transcript borrow prevents the caller from drawing the terminal
/// query set through this transcript before the constructor absorbs the table.
/// Fields are private: the terminal values, public target, prior fold weights
/// and row representation cannot change between construction and verification.
/// Root, geometry, target and fold weights must come from the preceding honest
/// verifier state; this API does not itself prove that upstream provenance.
pub struct TerminalTable<'a> {
    transcript: &'a mut Transcript,
    root: [u8;32],
    values: Vec<F256>,
    target_weights: Vec<F256>,
    target_claim: F256,
    mu: u32,
    rate_log: u32,
    basis: PcsBasis,
    fold_weights: Vec<F256>,
    representation: RowRepresentation,
    queries: Option<Vec<usize>>,
}

impl<'a> TerminalTable<'a> {
    pub fn encode_values(values:&[F256])->Vec<u8> {
        let mut out=Vec::with_capacity(32*values.len());
        for value in values { out.extend_from_slice(&value.canonical_bytes()); }
        out
    }

    /// Proposed payload codec: exactly 2^mu canonical 32-byte F256 values,
    /// length derived from authenticated geometry, with no trailing bytes.
    pub fn from_bytes(transcript:&'a mut Transcript,root:[u8;32],mu:u32,rate_log:u32,
                      basis:PcsBasis,bytes:&[u8],target_weights:Vec<F256>,
                      target_claim:F256,fold_weights:Vec<F256>,
                      representation:RowRepresentation)->Result<Self,TerminalError> {
        if mu>=usize::BITS { return Err(TerminalError::Geometry); }
        let length=(1usize<<mu).checked_mul(32).ok_or(TerminalError::Geometry)?;
        if length>u32::MAX as usize { return Err(TerminalError::Geometry); }
        if bytes.len()!=length { return Err(TerminalError::OpeningShape); }
        let values=bytes.chunks_exact(32).map(|b|F256::from_canonical_bytes(b.try_into().unwrap())).collect();
        Self::new(transcript,root,mu,rate_log,basis,values,target_weights,target_claim,fold_weights,representation)
    }

    pub fn new(transcript: &'a mut Transcript, root: [u8;32], mu: u32, rate_log: u32,
               basis: PcsBasis, values: Vec<F256>, target_weights: Vec<F256>,
               target_claim: F256, fold_weights: Vec<F256>,
               representation: RowRepresentation) -> Result<Self,TerminalError> {
        if mu.checked_add(rate_log).filter(|&n|n<=36 && n<usize::BITS).is_none()
            || !(2..=4).contains(&rate_log) {
            return Err(TerminalError::Geometry);
        }
        let k=1usize<<mu;
        if values.len()!=k || target_weights.len()!=k || fold_weights.is_empty()
            || values.len().checked_mul(32).filter(|&n|n<=u32::MAX as usize).is_none() {
            return Err(TerminalError::Geometry);
        }
        // New proof/transcript version is required before production use.
        let bytes=Self::encode_values(&values);
        transcript.absorb_bytes(dom::PCS,&bytes);
        Ok(Self{transcript,root,values,target_weights,target_claim,mu,rate_log,basis,
                fold_weights,representation,queries:None})
    }

    /// Uses the existing U32/U64 and distinct-sorted set distribution. A finite
    /// verifier query bound/abort analysis remains a separate interface premise.
    pub fn draw_queries(&mut self, requested: usize) -> Result<Vec<usize>,TerminalError> {
        if self.queries.is_some() { return Err(TerminalError::AlreadyQueried); }
        let n=1usize<<(self.mu+self.rate_log);
        if requested==0 { return Err(TerminalError::Geometry); }
        let s=requested.min(n);
        let mut queries=BTreeSet::new();
        while queries.len()<s {
            let q=if let Ok(n32)=u32::try_from(n) {
                self.transcript.challenge_u32(dom::PCS,n32) as usize
            } else { self.transcript.challenge_u64(dom::PCS,n as u64) as usize };
            queries.insert(q);
        }
        let queries:Vec<usize>=queries.into_iter().collect();
        self.queries=Some(queries.clone());
        Ok(queries)
    }

    /// Consume genuine prior-oracle row openings and the known fold weights.
    /// Each opening must individually equal the encoding of the fixed table.
    pub fn finish(self, openings: &[(Vec<K>,Vec<[u8;32]>)]) -> Result<(),TerminalError> {
        let queries=self.queries.ok_or(TerminalError::NotQueried)?;
        if openings.len()!=queries.len() {
            return Err(TerminalError::OpeningShape);
        }
        let paired=matches!(self.representation,RowRepresentation::ComponentSplit);
        let width=self.fold_weights.len().checked_mul(if paired {2}else{1})
            .ok_or(TerminalError::OpeningShape)?;
        for ((row,path),q) in openings.iter().zip(queries) {
            if row.len()!=width || path.len()!=(self.mu+self.rate_log) as usize {
                return Err(TerminalError::OpeningShape);
            }
            let mut bytes=Vec::with_capacity(16*row.len());
            for v in row { bytes.extend_from_slice(&v.canonical_bytes()); }
            if !verify_row(&self.root,q,&bytes,path) { return Err(TerminalError::MerkleOpening); }
            let observed=self.fold_weights.iter().enumerate().fold(F256::ZERO,|acc,(j,&w)| {
                let v=if paired { F256{lo:row[2*j],hi:row[2*j+1]} }
                    else { F256::from_k(row[j]) };
                acc+w*v
            });
            let x=tower::point(self.mu+self.rate_log,q as u64);
            let generator=match self.basis {
                PcsBasis::Tensor=>rs::tensor_row(x,self.mu),
                PcsBasis::Lagrange=>rs::lagrange_row(x,self.mu),
            };
            let expected=generator.iter().zip(&self.values)
                .fold(F256::ZERO,|acc,(&a,&v)|acc+F256::from_k(a)*v);
            if observed!=expected { return Err(TerminalError::RowEquality); }
        }
        let expected=self.target_weights.iter().zip(&self.values)
            .fold(F256::ZERO,|acc,(&a,&v)|acc+a*v);
        if expected!=self.target_claim { return Err(TerminalError::InnerProduct); }
        Ok(())
    }
}
