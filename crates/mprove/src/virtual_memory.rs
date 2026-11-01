//! Caller-owned memory queries, reduced to direct auxiliaries, exact
//! arithmetic subcubes, bytecode queries and preprocessing RAM0 queries.
//!
//! The complete register/RAM group is batched in [cycle,column] order.
//! Its values feed the actual Twist I1/I2/I3 request at that same point.
//! Address reductions then bind selectors to CPU columns; RamWa reduces
//! to Store-gated SUM, so no virtual address query loops back to itself.
//! Every residual still needs the surrounding bytecode/common PCS owner.
//! Root owns C3 activation and the single early commitment/terminal proof.

use crate::{
    address_bind, memory_construction as memory, memwire256 as twist,
    ram_init::{InitClaim, SparseRam0},
    virtual_batch::{self as batch, BatchProof, Component},
    virtual_consumer::{self, Owner},
};
use marith::layout::{Layout, SegId};
use mfield::tower256::F256 as F;
use mhash::{dom, Transcript};
use mpoly::{PolyId, VirtualClaim};
use msumcheck::BitTab;
use std::sync::Arc;

#[derive(Clone)]
pub struct MemoryProof {
    pub batch: BatchProof,
    pub memory: memory::MemorySection,
    pub write_address: Option<address_bind::AddressProof>,
}

/// No virtual memory value survives. Bytecode residuals are requests to
/// the owning Shout argument, never authorization to commit Fetch/Pc.
pub struct Residual {
    pub direct: Vec<twist::StageClaim>,
    pub bytecode: Vec<VirtualClaim>,
    pub initial: Vec<InitClaim>,
}

fn geometry(layout: &Layout, p: &twist::TwistStageParams) -> Result<Vec<SegId>, String> {
    if p.n != layout.log_t as usize || p.n > 24 || p.prior_row_low {
        return Err("virtual memory cycle geometry".into());
    }
    if p.regs {
        // Root's checked A1 prefix argument owns the third ECALL read.
        // Do not introduce a duplicate third read into this Twist instance.
        if (p.a, p.d, p.p, p.inc_code) != (6, 2, 2, twist::AUX_INC_REGS) {
            return Err("virtual register owner geometry".into());
        }
        Ok(vec![SegId::Rs1v, SegId::Rs2v, SegId::Rdv])
    } else {
        if (p.a, p.d, p.p, p.inc_code) != (30, 3, 1, twist::AUX_INC_RAM)
            || !(6..=29).contains(&p.log_words)
        {
            return Err("virtual full-width RAM owner geometry".into());
        }
        Ok(vec![SegId::RamR, SegId::RamWv, SegId::RamWa])
    }
}

fn components(layout: &Layout, ids: &[SegId]) -> Vec<Component> {
    ids.iter()
        .map(|&id| Component {
            id: PolyId::Segment(id.code()),
            variables: layout.log_t as usize + layout.alloc_width(id).trailing_zeros() as usize,
        })
        .collect()
}

fn begin(ts: &mut Transcript, layout: &Layout, p: &twist::TwistStageParams) {
    msumcheck::absorb_frame(
        ts,
        dom::TWIST,
        b"virtual-memory-owning-query-v1",
        &[
            layout.a_rom as u64,
            layout.log_t as u64,
            p.regs as u64,
            p.log_words as u64,
        ],
        0,
        &[],
    );
}

fn request(
    p: &twist::TwistStageParams,
    values: &[VirtualClaim],
) -> Result<twist::TwistRequest, String> {
    let n = p.n;
    let first = values.first().ok_or("virtual memory empty terminal")?;
    if first.point.len() != n + 6 || values.len() != 3 {
        return Err("virtual memory terminal geometry".into());
    }
    for c in values {
        if c.point.len() < n
            || c.point.len() > first.point.len()
            || c.point != first.point[..c.point.len()]
        {
            return Err("virtual memory terminal points are not shared".into());
        }
    }
    Ok(twist::TwistRequest {
        row: first.point[..n].to_vec(),
        q: first.point[n..].to_vec(),
        priors: values[..p.p + 1].iter().map(|q| q.value).collect(),
    })
}

fn tables(
    layout: &Layout,
    ids: &[SegId],
    rows: &impl address_bind::TraceBits,
) -> Result<Vec<Arc<BitTab>>, String> {
    let n = layout.log_t as usize;
    if rows.rows() != 1usize << n || rows.w_vars() != layout.total_cols() as usize {
        return Err("virtual memory packed trace geometry".into());
    }
    Ok(ids
        .iter()
        .map(|&id| {
            let width = layout.alloc_width(id) as usize;
            let base = layout.col_base(id) as usize;
            let mut bits = BitTab::zeroed(width << n);
            for col in 0..width {
                for row in 0..rows.rows() {
                    if rows.bit(row, base + col) != 0 {
                        bits.set_bit(row | (col << n));
                    }
                }
            }
            Arc::new(bits)
        })
        .collect())
}

fn route(
    layout: &Layout,
    claims: Vec<twist::StageClaim>,
    initial: Vec<InitClaim>,
) -> Result<Residual, String> {
    let cubes = layout.seg_subcubes();
    let mut out = Residual {
        direct: Vec::new(),
        bytecode: Vec::new(),
        initial,
    };
    for c in claims {
        let cube = if c.code & address_bind::EXACT_COMPONENT != 0 {
            let i = (c.code & !address_bind::EXACT_COMPONENT) as usize;
            Some(cubes.get(i).ok_or("virtual memory exact component index")?)
        } else if let Some(id) = SegId::from_code(c.code) {
            let mut matches = cubes.iter().filter(|s| {
                s.id == Some(id) && c.point.len() == layout.log_t as usize + s.log_len as usize
            });
            let cube = matches
                .next()
                .ok_or("virtual memory source component geometry")?;
            if matches.next().is_some() {
                return Err("ambiguous virtual memory source component".into());
            }
            Some(cube)
        } else {
            if c.code < 100 {
                return Err("virtual memory unknown source component".into());
            }
            None
        };
        if let Some(cube) = cube {
            let k = cube.log_len as usize;
            if c.point.len() != k + layout.log_t as usize {
                return Err("virtual memory exact component dimensions".into());
            }
            let id = cube.id.ok_or("virtual memory source padding")?;
            match virtual_consumer::owner(id)? {
                Some(Owner::Bytecode) => {
                    if cube.start != layout.col_base(id)
                        || 1u64 << k != layout.alloc_width(id) as u64
                    {
                        return Err("virtual memory bytecode component is not whole".into());
                    }
                    out.bytecode.push(VirtualClaim {
                        poly: PolyId::Segment(id.code()),
                        value: c.value,
                        point: c.point[k..].iter().chain(&c.point[..k]).copied().collect(),
                    });
                }
                None => out.direct.push(c),
                _ => {
                    return Err(
                        "virtual memory left a circular or unrelated virtual residual".into(),
                    )
                }
            }
        } else {
            out.direct.push(c);
        }
    }
    Ok(out)
}

/// Inputs are the complete verifier-owned group, including downstream
/// requests from Shift. Auxiliaries must already be in the early cm_G;
/// `build_twist_aux` is challenge free and is the precommit source.
pub fn prove(
    ts: &mut Transcript,
    layout: &Layout,
    params: &twist::TwistStageParams,
    trace: &mmem::twist::TwistTrace,
    initial: Option<&SparseRam0>,
    rows: &impl address_bind::TraceBits,
    requests: &[VirtualClaim],
) -> Result<(MemoryProof, Residual), String> {
    let ids = geometry(layout, params)?;
    if params.regs == initial.is_some()
        || initial.is_some_and(|r| r.log_slots() != params.log_words)
    {
        return Err("virtual memory initializer geometry".into());
    }
    begin(ts, layout, params);
    let (batch, values) = batch::prove(
        ts,
        &components(layout, &ids),
        requests,
        &tables(layout, &ids, rows)?,
    )?;
    let query = request(params, &values)?;
    let codes: Vec<_> = ids[..params.p + 1].iter().map(|s| s.code()).collect();
    let (mut stage, memory, initial) =
        memory::prove_at(ts, trace, params, initial, codes, layout, rows, &query)?;
    let write_address = if params.regs {
        None
    } else {
        let q = address_bind::ram_write_byte_query(layout, &values[2].point, values[2].value)?;
        let (proof, claims) = address_bind::prove(layout, rows, &q, ts)?;
        stage.claims.extend(
            claims
                .into_iter()
                .map(|(code, point, value)| twist::StageClaim { code, point, value }),
        );
        Some(proof)
    };
    Ok((
        MemoryProof {
            batch,
            memory,
            write_address,
        },
        route(layout, stage.claims, initial)?,
    ))
}

pub fn verify(
    ts: &mut Transcript,
    layout: &Layout,
    params: &twist::TwistStageParams,
    requests: &[VirtualClaim],
    proof: &MemoryProof,
) -> Result<Residual, String> {
    let ids = geometry(layout, params)?;
    if proof.write_address.is_some() == params.regs {
        return Err("virtual memory byte-address proof presence".into());
    }
    begin(ts, layout, params);
    let values = batch::verify(ts, &components(layout, &ids), requests, &proof.batch)?;
    let query = request(params, &values)?;
    let codes: Vec<_> = ids[..params.p + 1].iter().map(|s| s.code()).collect();
    let (mut residual, initial) = memory::verify_at(
        ts,
        params,
        &codes,
        &proof.memory,
        layout,
        !params.regs,
        &query,
    )?;
    if let Some(address) = &proof.write_address {
        let q = address_bind::ram_write_byte_query(layout, &values[2].point, values[2].value)?;
        residual.extend(
            address_bind::verify(layout, &q, address, ts)?
                .into_iter()
                .map(|(code, point, value)| twist::StageClaim { code, point, value }),
        );
    }
    route(layout, residual, initial)
}

/// Verifier-owned direct-only component list. The full-layout indices are
/// kept as keys; compaction never changes the meaning of an A1/Alu claim.
pub fn direct_components(layout: &Layout) -> Result<Vec<usize>, String> {
    layout
        .seg_subcubes()
        .iter()
        .enumerate()
        .filter_map(|(i, c)| match c.id.map(virtual_consumer::owner) {
            Some(Ok(None)) => Some(Ok(i)),
            Some(Ok(Some(_))) | None => None,
            Some(Err(e)) => Some(Err(e)),
        })
        .collect()
}

pub fn remap_exact(
    layout: &Layout,
    full_indices: &[usize],
    code: u32,
    point_len: usize,
) -> Result<usize, String> {
    if full_indices != direct_components(layout)? {
        return Err("direct-only component inventory".into());
    }
    if code & address_bind::EXACT_COMPONENT == 0 {
        return Err("expected exact source selector".into());
    }
    let full = (code & !address_bind::EXACT_COMPONENT) as usize;
    let cubes = layout.seg_subcubes();
    let cube = cubes.get(full).ok_or("direct-only full source index")?;
    if point_len != cube.log_len as usize + layout.log_t as usize {
        return Err("direct-only source local dimensions".into());
    }
    full_indices
        .iter()
        .position(|&i| i == full)
        .ok_or("virtual source cannot enter direct-only PCS".into())
}

/// Canonical owner payload. The root still owns C3 section selection and
/// its transport codec. Batch shape is derived from the verifier's geometry;
/// the optional RamWa proof uses the existing bounded MEM4 address encoding.
pub fn to_bytes(
    layout: &Layout,
    params: &twist::TwistStageParams,
    proof: &MemoryProof,
) -> Result<Vec<u8>, String> {
    geometry(layout, params)?;
    if proof.batch.rounds.len() != params.n + 6
        || proof.batch.values.len() != 3
        || proof.write_address.is_some() == params.regs
    {
        return Err("virtual memory codec proof geometry".into());
    }
    let mut output = b"VMEM0001".to_vec();
    for round in &proof.batch.rounds {
        crate::wire::put_fields256(&mut output, round);
    }
    crate::wire::put_fields256(&mut output, &proof.batch.values);
    let mut memory = proof.memory.clone();
    if let Some(address) = &proof.write_address {
        memory.addresses.push(address.clone());
    }
    output.extend_from_slice(&memory::to_bytes(&memory));
    Ok(output)
}

pub fn from_bytes(
    layout: &Layout,
    params: &twist::TwistStageParams,
    bytes: &[u8],
) -> Result<MemoryProof, String> {
    geometry(layout, params)?;
    let prefix = 8 + 32 * (3 * (params.n + 6) + 3);
    if bytes.len() < prefix || bytes.len() > 1 << 24 {
        return Err("virtual memory codec length".into());
    }
    let mut reader = crate::wire::SectionReader::new(&bytes[..prefix]);
    if reader.take(8).map_err(|e| e.to_string())? != b"VMEM0001" {
        return Err("virtual memory codec version".into());
    }
    let mut rounds = Vec::with_capacity(params.n + 6);
    for _ in 0..params.n + 6 {
        rounds.push(
            reader
                .fields256(3)
                .map_err(|e| e.to_string())?
                .try_into()
                .map_err(|_| "virtual memory codec batch degree")?,
        );
    }
    let values = reader.fields256(3).map_err(|e| e.to_string())?;
    let mut memory = memory::from_bytes(&bytes[prefix..])?;
    if memory.addresses.len() != params.p + 1 + usize::from(!params.regs)
        || memory.initial.len() != if params.regs { 0 } else { params.p + 1 }
    {
        return Err("virtual memory codec reduction count".into());
    }
    let write_address = if params.regs {
        None
    } else {
        memory.addresses.pop()
    };
    Ok(MemoryProof {
        batch: BatchProof { rounds, values },
        memory,
        write_address,
    })
}
