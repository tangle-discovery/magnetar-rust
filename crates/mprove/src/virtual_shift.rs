//! Consume actual VS ShiftOut requests before the register consumer closes.
use crate::{
    memwire_stages256::{self as router, ShiftChecks, ShiftStageProof},
    virtual_consumer::{column_claim, Inventory, Owner},
};
use marith::{
    cols::Cols,
    layout::{Layout, SegId},
};
use mhash::Transcript;
use mpoly::{PolyId, VirtualClaim};

#[derive(Clone)]
pub struct ShiftProof {
    pub queries: Vec<ShiftStageProof>,
}

fn point(layout: &Layout, request: &VirtualClaim) -> Result<Vec<mfield::tower256::F256>, String> {
    let n = layout.log_t as usize;
    if request.poly != PolyId::Segment(SegId::ShiftOut.code()) || request.point.len() != n + 6 {
        return Err("virtual shift owner request geometry".into());
    }
    Ok(request.point[n..]
        .iter()
        .chain(&request.point[..n])
        .copied()
        .collect())
}
fn route(layout: &Layout, inventory: &mut Inventory, check: ShiftChecks) -> Result<(), String> {
    if check.rho.len() != 21 + layout.log_t as usize
        || check.hlo_lanes.len() != 16
        || check.hhi_lanes.len() != 16
    {
        return Err("virtual shift residual geometry".into());
    }
    let rho = &check.rho;
    inventory.add_stage((
        SegId::Rs1v.code(),
        [&rho[8..14], &rho[21..]].concat(),
        check.rs1v_claim,
    ))?;
    let cols = Cols::new(layout.clone());
    for i in 0..16 {
        inventory.add_stage(column_claim(
            layout,
            cols.fhlo(i),
            &rho[21..],
            check.hlo_lanes[i as usize],
        )?)?;
        inventory.add_stage(column_claim(
            layout,
            cols.fhhi(i),
            &rho[21..],
            check.hhi_lanes[i as usize],
        )?)?;
    }
    Ok(())
}

pub fn prove(
    ts: &mut Transcript,
    layout: &Layout,
    inventory: &mut Inventory,
    witness: &mspartan::WitnessBits,
) -> Result<ShiftProof, String> {
    if witness.rows() != 1usize << layout.log_t || witness.w_vars() != layout.total_cols() as usize
    {
        return Err("virtual shift witness geometry".into());
    }
    let (_, requests) = inventory.take(Owner::Shift)?;
    if requests.is_empty() {
        return Err("virtual shift request inventory is empty".into());
    }
    let cols = Cols::new(layout.clone());
    let sources: Vec<_> = (0..witness.rows())
        .map(|j| {
            (0..64).fold(0u64, |v, b| {
                v | ((witness.bit(j, cols.rs1v as usize + b) as u64) << b)
            })
        })
        .collect();
    let lanes: Vec<_> = (0..witness.rows())
        .map(|j| {
            (0..16).fold((0u16, 0u16), |(lo, hi), b| {
                (
                    lo | ((witness.bit(j, cols.fhlo(b) as usize) as u16) << b),
                    hi | ((witness.bit(j, cols.fhhi(b) as usize) as u16) << b),
                )
            })
        })
        .collect();
    let mut queries = Vec::new();
    for request in requests {
        let query = point(layout, &request)?;
        let output = router::shift_stage_prove_at(
            ts,
            &sources,
            &lanes,
            layout.log_t as usize,
            &query,
            request.value,
        )?;
        let check = ShiftChecks {
            rho: output.proof.sc.rho.clone(),
            r_o: output.r_o,
            r_j: output.r_j,
            y_claim: output.proof.y_claim,
            rs1v_claim: output.proof.rs1v_claim,
            hlo_lanes: output.proof.hlo_lanes.clone(),
            hhi_lanes: output.proof.hhi_lanes.clone(),
        };
        route(layout, inventory, check)?;
        queries.push(output.proof);
    }
    Ok(ShiftProof { queries })
}

pub fn verify(
    ts: &mut Transcript,
    layout: &Layout,
    inventory: &mut Inventory,
    proof: &ShiftProof,
) -> Result<(), String> {
    let (_, requests) = inventory.take(Owner::Shift)?;
    if requests.is_empty() || proof.queries.len() != requests.len() {
        return Err("virtual shift proof inventory".into());
    }
    for (request, proof) in requests.iter().zip(&proof.queries) {
        let query = point(layout, request)?;
        let check =
            router::shift_stage_verify_at(ts, layout.log_t as usize, &query, request.value, proof)?;
        route(layout, inventory, check)?;
    }
    Ok(())
}
