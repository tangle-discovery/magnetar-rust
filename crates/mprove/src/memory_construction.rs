//! Architectural Twist wrappers: one-hot checks, arithmetic address binding,
//! and sparse preprocessing obligations, with one canonical section envelope.
use crate::{
    address_bind::{self, AddressProof},
    memstages::{self, ScProof},
    memwire256::{self as twist, StageClaim, TwistStageOut, TwistStageParams, TwistStageProof},
    ram_init::{self, InitClaim, SparseRam0},
    wire::{put_fields256, put_u32, SectionReader},
};
use marith::layout::Layout;
use mhash::Transcript;

#[derive(Clone)]
pub struct MemorySection {
    pub twist: TwistStageProof,
    pub addresses: Vec<AddressProof>,
    pub initial: Vec<ScProof>,
}

pub fn prove(
    ts: &mut Transcript,
    trace: &mmem::twist::TwistTrace,
    params: &TwistStageParams,
    initial: Option<&SparseRam0>,
    codes: Vec<u32>,
    layout: &Layout,
    rows: &impl address_bind::TraceBits,
) -> Result<(TwistStageOut, MemorySection, Vec<InitClaim>), String> {
    let mut stage = if let Some(ram) = initial {
        twist::twist_stage_prove_sparse(ts, trace, params, &ram.entries, codes)
    } else {
        twist::twist_stage_prove(ts, trace, params, &[], codes)
    };
    finish_prove(ts, stage, params, initial, layout, rows, false)
}

/// Actual caller-point variant: every supplied virtual prior is consumed
/// by the existing sparse I1/I2/I3 identities before source address and
/// initializer obligations are reduced. No prior is re-emitted for PCS.
pub fn prove_at(
    ts: &mut Transcript,
    trace: &mmem::twist::TwistTrace,
    params: &TwistStageParams,
    initial: Option<&SparseRam0>,
    codes: Vec<u32>,
    layout: &Layout,
    rows: &impl address_bind::TraceBits,
    request: &twist::TwistRequest,
) -> Result<(TwistStageOut, MemorySection, Vec<InitClaim>), String> {
    let entries = initial.map(|ram| ram.entries.as_slice()).unwrap_or(&[]);
    let stage = twist::twist_stage_prove_at(
        ts,
        trace,
        params,
        entries,
        codes,
        initial.is_some(),
        request,
    )?;
    finish_prove(ts, stage, params, initial, layout, rows, true)
}

fn finish_prove(
    ts: &mut Transcript,
    mut stage: TwistStageOut,
    params: &TwistStageParams,
    initial: Option<&SparseRam0>,
    layout: &Layout,
    rows: &impl address_bind::TraceBits,
    caller_owned: bool,
) -> Result<(TwistStageOut, MemorySection, Vec<InitClaim>), String> {
    let mut addresses = Vec::new();
    for q in &stage.addresses {
        let requested = if caller_owned {
            address_bind::for_caller(q)
        } else {
            q.clone()
        };
        let q = &requested;
        let (proof, residual) = address_bind::prove(layout, rows, q, ts)?;
        stage
            .claims
            .extend(residual.into_iter().map(|(code, point, value)| StageClaim {
                code,
                point,
                value,
            }));
        addresses.push(proof);
    }
    let mut initial_proofs = Vec::new();
    let mut initial_claims = Vec::new();
    if let Some(ram) = initial {
        for (i, source) in stage
            .proof
            .i2
            .iter()
            .chain(std::iter::once(&stage.proof.i3))
            .enumerate()
        {
            let (proof, residual) = ram_init::prove(
                ram,
                &source.rho[..params.a],
                &stage.proof.q,
                stage.proof.ram0_iota[i],
                ts,
            )?;
            initial_proofs.push(proof);
            initial_claims.extend(residual);
        }
    }
    let section = MemorySection {
        twist: stage.proof.clone(),
        addresses,
        initial: initial_proofs,
    };
    Ok((stage, section, initial_claims))
}

pub fn verify(
    ts: &mut Transcript,
    params: &TwistStageParams,
    codes: &[u32],
    section: &MemorySection,
    layout: &Layout,
    sparse_initial: bool,
) -> Result<(Vec<StageClaim>, Vec<InitClaim>), String> {
    let (mut residual, queries) =
        twist::twist_stage_verify_queries(ts, params, codes, &section.twist, sparse_initial)?;
    finish_verify(
        ts,
        params,
        section,
        layout,
        sparse_initial,
        residual,
        queries,
        false,
    )
}

pub fn verify_at(
    ts: &mut Transcript,
    params: &TwistStageParams,
    codes: &[u32],
    section: &MemorySection,
    layout: &Layout,
    sparse_initial: bool,
    request: &twist::TwistRequest,
) -> Result<(Vec<StageClaim>, Vec<InitClaim>), String> {
    let (residual, queries) =
        twist::twist_stage_verify_at(ts, params, codes, &section.twist, sparse_initial, request)?;
    finish_verify(
        ts,
        params,
        section,
        layout,
        sparse_initial,
        residual,
        queries,
        true,
    )
}

fn finish_verify(
    ts: &mut Transcript,
    params: &TwistStageParams,
    section: &MemorySection,
    layout: &Layout,
    sparse_initial: bool,
    mut residual: Vec<StageClaim>,
    queries: Vec<address_bind::AddressQuery>,
    caller_owned: bool,
) -> Result<(Vec<StageClaim>, Vec<InitClaim>), String> {
    if queries.len() != section.addresses.len()
        || section.initial.len() != if sparse_initial { params.p + 1 } else { 0 }
    {
        return Err("architectural memory reduction count".into());
    }
    for (query, proof) in queries.iter().zip(&section.addresses) {
        let requested = if caller_owned {
            address_bind::for_caller(query)
        } else {
            query.clone()
        };
        let query = &requested;
        residual.extend(
            address_bind::verify(layout, query, proof, ts)?
                .into_iter()
                .map(|(code, point, value)| StageClaim { code, point, value }),
        );
    }
    let mut initial_claims = Vec::new();
    if sparse_initial {
        for (i, source) in section
            .twist
            .i2
            .iter()
            .chain(std::iter::once(&section.twist.i3))
            .enumerate()
        {
            initial_claims.extend(ram_init::verify(
                params.log_words,
                &source.rho[..params.a],
                &section.twist.q,
                section.twist.ram0_iota[i],
                &section.initial[i],
                ts,
            )?);
        }
    }
    Ok((residual, initial_claims))
}

fn put_blob(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}
fn get_blob<'a>(reader: &mut SectionReader<'a>) -> Result<&'a [u8], String> {
    let len = reader.u32().map_err(|e| e.to_string())? as usize;
    reader.take(len).map_err(|e| e.to_string())
}
fn get_sc(bytes: &[u8]) -> Result<ScProof, String> {
    let mut r = SectionReader::new(bytes);
    let n = r.u32().map_err(|e| e.to_string())? as usize;
    if n > 64 {
        return Err("architectural memory sumcheck round bound".into());
    }
    let mut rounds = Vec::with_capacity(n);
    for _ in 0..n {
        let degree = r.u32().map_err(|e| e.to_string())? as usize;
        if !(2..=41).contains(&degree) {
            return Err("architectural memory sumcheck degree bound".into());
        }
        rounds.push(r.fields256(degree).map_err(|e| e.to_string())?);
    }
    let n = r.u32().map_err(|e| e.to_string())? as usize;
    if n > 128 {
        return Err("architectural memory sumcheck final bound".into());
    }
    let finals = r.fields256(n).map_err(|e| e.to_string())?;
    if !r.done() {
        return Err("architectural memory sumcheck trailing bytes".into());
    }
    Ok(ScProof { rounds, finals })
}
pub fn to_bytes(section: &MemorySection) -> Vec<u8> {
    let mut out = b"MEM4".to_vec();
    put_blob(&mut out, &twist::twist_stage_to_bytes(&section.twist));
    put_u32(&mut out, section.addresses.len() as u32);
    for proof in &section.addresses {
        put_blob(&mut out, &memstages::sc_to_bytes(&proof.sc));
        put_u32(&mut out, proof.columns.len() as u32);
        put_fields256(&mut out, &proof.columns);
    }
    put_u32(&mut out, section.initial.len() as u32);
    for proof in &section.initial {
        put_blob(&mut out, &memstages::sc_to_bytes(proof));
    }
    out
}
pub fn from_bytes(bytes: &[u8]) -> Result<MemorySection, String> {
    let mut r = SectionReader::new(bytes);
    if r.take(4).map_err(|e| e.to_string())? != b"MEM4" {
        return Err("architectural memory section ABI".into());
    }
    let twist = twist::twist_stage_from_bytes(get_blob(&mut r)?)?;
    let n = r.u32().map_err(|e| e.to_string())?;
    if n > 4 {
        return Err("architectural memory address count".into());
    }
    let mut addresses = Vec::new();
    for _ in 0..n {
        let sc = get_sc(get_blob(&mut r)?)?;
        let n = r.u32().map_err(|e| e.to_string())? as usize;
        if n > 128 {
            return Err("architectural memory column count".into());
        }
        let columns = r.fields256(n).map_err(|e| e.to_string())?;
        addresses.push(AddressProof { sc, columns });
    }
    let n = r.u32().map_err(|e| e.to_string())?;
    if n > 4 {
        return Err("sparse initial memory proof count".into());
    }
    let mut initial = Vec::new();
    for _ in 0..n {
        initial.push(get_sc(get_blob(&mut r)?)?);
    }
    if !r.done() {
        return Err("trailing architectural memory section bytes".into());
    }
    Ok(MemorySection {
        twist,
        addresses,
        initial,
    })
}
