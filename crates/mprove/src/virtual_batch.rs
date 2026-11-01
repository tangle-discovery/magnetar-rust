//! Batch caller-owned virtual evaluations to one common point per component.
//!
//! This sends NO commitment. After fixing the complete request list, draw
//! independent alpha_i and sumcheck sum_i alpha_i*v_i =
//! sum_x sum_i alpha_i*eq(p_i||0,x)*V_component(i)(x_local).
//! Shorter components are constant in dummy variables; the zero-suffix
//! equality factor makes their Boolean dummy sum exactly one (even in
//! characteristic two). One shared challenge stream gives all components
//! the same point prefix, so register/RAM consumers can use a common
//! instance point and common value-bit coordinates.
//!
//! Input tables stay bit-packed and use the canonical lazy compact engine.
//! The caller must discharge EVERY returned value with its owning argument;
//! a batch proof alone never authenticates a virtual table. Conditional
//! algebraic error <= (1+2*max_variables)/2^256, excluding the owners/FS.

use mfield::{tower256::F256 as F, K};
use mhash::{dom, Transcript};
use mpoly::{PolyId, VirtualClaim};
use msumcheck::{BitTab, CFactor, ChallengeSource, SumcheckVerifier};
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct Component {
    pub id: PolyId,
    pub variables: usize,
}

#[derive(Clone, Debug)]
pub struct BatchProof {
    pub rounds: Vec<[F; 3]>,
    /// One value per verifier-owned component, never a proof-supplied id list.
    pub values: Vec<F>,
}

fn id_words(id: PolyId) -> [u64; 2] {
    match id {
        PolyId::Segment(i) => [0, i as u64],
        PolyId::Aux(i) => [1, i as u64],
        PolyId::MosaicG(i) => [2, i as u64],
        PolyId::Rom(i) => [3, i as u64],
        PolyId::Ram0 => [4, 0],
        PolyId::Packed(i) => [5, i as u64],
    }
}

fn validate(components: &[Component], requests: &[VirtualClaim])
    -> Result<(usize, Vec<usize>), String>
{
    if components.is_empty() || components.len() > 64 || requests.is_empty() || requests.len() > 1024 {
        return Err("virtual batch inventory outside supported range".into());
    }
    let mut used = vec![false; components.len()];
    for (i, component) in components.iter().enumerate() {
        if component.variables > 40 || components[..i].iter().any(|c| c.id == component.id) {
            return Err("virtual batch component geometry or duplicate identity".into());
        }
    }
    let mut indices = Vec::with_capacity(requests.len());
    for (i, request) in requests.iter().enumerate() {
        let index = components.iter().position(|c| c.id == request.poly)
            .ok_or("virtual batch request has no owning component")?;
        if request.point.len() != components[index].variables {
            return Err("virtual batch request point dimensions".into());
        }
        for old in &requests[..i] {
            if old.poly == request.poly && old.point == request.point && old.value != request.value {
                return Err("virtual batch conflicting evaluations at the same point".into());
            }
        }
        used[index] = true;
        indices.push(index);
    }
    if used.iter().any(|u| !u) { return Err("virtual batch component has no requested evaluation".into()); }
    Ok((components.iter().map(|c| c.variables).max().unwrap(), indices))
}

fn bind(ts: &mut Transcript, components: &[Component], requests: &[VirtualClaim]) -> Vec<F> {
    let mut shape = vec![components.len() as u64, requests.len() as u64];
    for c in components {
        shape.extend_from_slice(&id_words(c.id));shape.push(c.variables as u64);
    }
    msumcheck::absorb_frame(ts, dom::VS_INNER, b"virtual-consumer-batch-v1", &shape, 0, &[]);
    for (i, request) in requests.iter().enumerate() {
        let mut value = request.point.clone();value.push(request.value);
        msumcheck::absorb_frame(ts, dom::VS_INNER, b"virtual-consumer-batch-request-v1",
            &id_words(request.poly), i as u64, &value);
    }
    (0..requests.len()).map(|_| ts.challenge_field256(dom::VS_INNER)).collect()
}

fn terminal(ts: &mut Transcript, values: &[F]) {
    msumcheck::absorb_frame(ts, dom::VS_INNER, b"virtual-consumer-batch-terminal-v1",
        &[values.len() as u64], 0, values);
}

fn final_value(requests: &[VirtualClaim], indices: &[usize], alphas: &[F],
               point: &[F], values: &[F]) -> F {
    requests.iter().zip(indices).zip(alphas).fold(F::ZERO, |sum, ((q, &index), &alpha)| {
        let local = q.point.len();
        let dummy = point[local..].iter().fold(F::ONE, |a, &r| a*(F::ONE+r));
        sum + alpha*mpoly::eq_points256(&q.point, &point[..local])*dummy*values[index]
    })
}

fn outputs(components: &[Component], point: &[F], values: &[F]) -> Vec<VirtualClaim> {
    components.iter().zip(values).map(|(c,&value)| VirtualClaim {
        poly:c.id, point:point[..c.variables].to_vec(), value
    }).collect()
}

struct Recorder<'a> { transcript: &'a mut Transcript, point: Vec<F> }
impl ChallengeSource for Recorder<'_> {
    fn absorb_bytes(&mut self, d: u32, b: &[u8]) { self.transcript.absorb_bytes(d,b); }
    fn challenge_field(&mut self, d: u32) -> K { self.transcript.challenge_field(d) }
    fn challenge_field256(&mut self, d: u32) -> F {
        let r=self.transcript.challenge_field256(d);self.point.push(r);r
    }
}

/// Tables have their component's own LSB-first variable order. Choose cycle
/// coordinates first when a downstream memory consumer needs a common rinst.
pub fn prove(ts: &mut Transcript, components: &[Component], requests: &[VirtualClaim],
             tables: &[Arc<BitTab>]) -> Result<(BatchProof, Vec<VirtualClaim>), String> {
    let (variables, indices) = validate(components,requests)?;
    if tables.len()!=components.len() || tables.iter().zip(components)
        .any(|(t,c)|t.bits!=1usize<<c.variables || t.words.len()!=t.bits.div_ceil(128)) {
        return Err("virtual batch packed witness dimensions".into());
    }
    let alphas=bind(ts,components,requests);
    let products:Vec<Vec<CFactor>>=requests.iter().zip(&indices).zip(&alphas).map(|((q,&index),&alpha)| {
        let mut full=q.point.clone();full.resize(variables,F::ZERO);
        vec![CFactor::tab8p(Arc::clone(&tables[index]),(0..q.point.len()).collect()),
             CFactor::Eq {pt:full,pos:(0..variables).collect(),scalar:alpha}]
    }).collect();
    let mut recorder=Recorder{transcript:ts,point:Vec::with_capacity(variables)};
    let (rounds,finals)=msumcheck::prove_compact(products,variables,&mut recorder,dom::VS_INNER,
        crate::fill_threads()).map_err(|e|e.to_string())?;
    if recorder.point.len()!=variables { return Err("virtual batch challenge schedule".into()); }
    let point=recorder.point;
    let mut values=vec![None;components.len()];
    for (&index,f) in indices.iter().zip(&finals) {
        if let Some(old)=values[index] {
            if old!=f[0] { return Err("virtual batch shared witness terminal mismatch".into()); }
        }
        values[index]=Some(f[0]);
    }
    let values:Vec<F>=values.into_iter().map(Option::unwrap).collect();
    let mut check=SumcheckVerifier::new(requests.iter().zip(&alphas)
        .fold(F::ZERO,|s,(q,&a)|s+a*q.value),variables);
    let mut fixed=Vec::with_capacity(variables);
    for (rp,&r) in rounds.iter().zip(&point) {
        check.verify_sum(rp,2).map_err(|e|e.to_string())?;check.fold(rp,r);
        fixed.push(rp.as_slice().try_into().map_err(|_|"virtual batch polynomial dimensions")?);
    }
    check.final_check(final_value(requests,&indices,&alphas,&point,&values)).map_err(|e|e.to_string())?;
    terminal(ts,&values);
    let claims=outputs(components,&point,&values);
    Ok((BatchProof{rounds:fixed,values},claims))
}

pub fn verify(ts: &mut Transcript, components: &[Component], requests: &[VirtualClaim],
              proof: &BatchProof) -> Result<Vec<VirtualClaim>, String> {
    let (variables,indices)=validate(components,requests)?;
    if proof.rounds.len()!=variables || proof.values.len()!=components.len() {
        return Err("virtual batch proof dimensions".into());
    }
    let alphas=bind(ts,components,requests);
    let mut check=SumcheckVerifier::new(requests.iter().zip(&alphas)
        .fold(F::ZERO,|s,(q,&a)|s+a*q.value),variables);
    for rp in &proof.rounds {
        check.round(ts,dom::VS_INNER,rp,2).map_err(|e|e.to_string())?;
    }
    let point=check.challenges.clone();
    check.final_check(final_value(requests,&indices,&alphas,&point,&proof.values))
        .map_err(|e|e.to_string())?;
    terminal(ts,&proof.values);
    Ok(outputs(components,&point,&proof.values))
}
