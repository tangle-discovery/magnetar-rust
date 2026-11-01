//! Exact incoming-instance adapters for the existing F256 consumers.
//!
//! VS claims use [instance, local-column]. Residual segment claims use
//! [local-column, instance], as the current Mosaic component tables do.
//! No adapter commits or opens a polynomial. Address obligations are explicit:
//! discharging values alone cannot certify a complete execution argument.

use crate::memwire256::{self as twist, StageClaim, TwistStageParams, TwistStageProof};
use crate::memwire_stages256::{self as router, ShiftStageProof};
use marith::layout::{Layout, SegId};
use mfield::tower256::F256;
use mhash::Transcript;
use mpoly::{PolyId, VirtualClaim};

/// Verified address bits at the consumer's own cycle point. A subsequent
/// reduction must bind these to the CPU's effective port/address expression.
/// They are deliberately not silently dropped or marked as PCS claims.
pub struct AddressObligation {
    pub sequence: usize,
    pub cycle_point: Vec<F256>,
    pub bits: Vec<F256>,
}

/// Public layout metadata, not a new polynomial/field/PCS primitive. Unpinned
/// segments can have two subcubes with the same dimension, so code+dimension
/// alone cannot identify an evaluation's committed source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WitnessLocation {
    pub start: u64,
    pub log_columns: u32,
}
pub struct LocatedClaim {
    pub claim: VirtualClaim,
    pub witness_subcube: Option<WitnessLocation>,
}

pub struct CommittedGeometry {
    pub poly: PolyId,
    pub variables: usize,
    pub witness_subcube: Option<WitnessLocation>,
}

pub fn is_direct_segment(id: SegId) -> bool {
    matches!(
        id,
        SegId::Alu
            | SegId::Flags
            | SegId::StoreCopy
            | SegId::LowBits
            | SegId::Tape
            | SegId::IncState
    )
}

/// Deterministic source selection for the canonical PCS builder. The existing
/// packing/commitment implementation must use exactly these witness subcubes,
/// then its already registered auxiliaries; no virtual bytes are selected.
pub fn direct_witness_subcubes(layout: &Layout) -> Vec<marith::layout::Subcube> {
    layout
        .seg_subcubes()
        .into_iter()
        .filter(|sc| sc.id.is_some_and(is_direct_segment))
        .collect()
}

pub fn direct_witness_geometry(layout: &Layout) -> Vec<CommittedGeometry> {
    direct_witness_subcubes(layout)
        .into_iter()
        .map(|sc| CommittedGeometry {
            poly: PolyId::Segment(sc.id.unwrap().code()),
            variables: sc.log_len as usize + layout.log_t as usize,
            witness_subcube: Some(WitnessLocation {
                start: sc.start,
                log_columns: sc.log_len,
            }),
        })
        .collect()
}

/// Keep VS's public layout ordinal while partitioning its verified outputs.
/// The ordinal, not a code/length guess, identifies split direct segments.
pub fn partition_vs_claims(
    layout: &Layout,
    claims: &[VirtualClaim],
) -> Result<(Vec<LocatedClaim>, Vec<VirtualClaim>), String> {
    let subcubes = layout.seg_subcubes();
    if claims.len() != subcubes.len() {
        return Err("VS claim inventory differs from public layout".into());
    }
    let mut direct = Vec::new();
    let mut virtual_ = Vec::new();
    let n = layout.log_t as usize;
    for (c, sc) in claims.iter().zip(subcubes) {
        let id = sc.id.unwrap();
        if c.poly != PolyId::Segment(id.code()) || c.point.len() != n + sc.log_len as usize {
            return Err("VS claim order/geometry differs from public layout".into());
        }
        if is_direct_segment(id) {
            let mut point = c.point[n..].to_vec();
            point.extend_from_slice(&c.point[..n]);
            direct.push(LocatedClaim {
                claim: VirtualClaim {
                    poly: c.poly,
                    point,
                    value: c.value,
                },
                witness_subcube: Some(WitnessLocation {
                    start: sc.start,
                    log_columns: sc.log_len,
                }),
            });
        } else {
            virtual_.push(c.clone());
        }
    }
    Ok((direct, virtual_))
}

/// Resolved component indices use the existing Mosaic claim representation.
/// The verifier derives the same public list, so indices are never proof-selected.
pub fn resolve_final_residuals(
    layout: &Layout,
    claims: &[LocatedClaim],
    committed: &[CommittedGeometry],
) -> Result<Vec<(usize, Vec<F256>, F256)>, String> {
    check_located_final_residuals(layout, claims, committed)?;
    claims
        .iter()
        .map(|c| {
            let indices = committed
                .iter()
                .enumerate()
                .filter(|(_, g)| {
                    g.poly == c.claim.poly
                        && g.variables == c.claim.point.len()
                        && g.witness_subcube == c.witness_subcube
                })
                .map(|(i, _)| i)
                .collect::<Vec<_>>();
            if indices.len() != 1 {
                return Err("committed component identity is not unique".into());
            }
            Ok((indices[0], c.claim.point.clone(), c.claim.value))
        })
        .collect()
}

/// Exact terminal interface for the PCS owner, including location when a
/// segment is split into multiple committed subcubes. Geometry is public and
/// must describe G before its commitment, never be selected from proof data.
pub fn check_located_final_residuals(
    layout: &Layout,
    claims: &[LocatedClaim],
    committed: &[CommittedGeometry],
) -> Result<(), String> {
    for g in committed {
        if let PolyId::Segment(code) = g.poly {
            if !SegId::from_code(code).is_some_and(is_direct_segment) {
                return Err("virtual/unknown segment present in committed public geometry".into());
            }
        }
    }
    for located in claims {
        let c = &located.claim;
        check_final_residuals(std::slice::from_ref(c), &[(c.poly, c.point.len())])?;
        if let PolyId::Segment(code) = c.poly {
            let subcubes = layout.seg_subcubes();
            let matches = subcubes
                .iter()
                .filter(|sc| {
                    sc.id.map(SegId::code) == Some(code)
                        && c.point.len() == sc.log_len as usize + layout.log_t as usize
                })
                .collect::<Vec<_>>();
            if matches.len() != 1 && located.witness_subcube.is_none() {
                return Err("ambiguous residual missing exact public subcube location".into());
            }
            if let Some(location) = located.witness_subcube {
                if !matches
                    .iter()
                    .any(|sc| sc.start == location.start && sc.log_len == location.log_columns)
                {
                    return Err("residual location differs from canonical witness layout".into());
                }
            }
        }
        if !committed.iter().any(|g| {
            g.poly == c.poly
                && g.variables == c.point.len()
                && g.witness_subcube == located.witness_subcube
        }) {
            return Err("located residual absent from committed public geometry".into());
        }
    }
    Ok(())
}

/// Partial discharge of register/RAM *values*. This is not a complete memory
/// argument until `addresses` are linked to the CPU and `ram0` to the key.
pub struct TwistResiduals {
    pub pcs: Vec<VirtualClaim>,
    pub ram0: Vec<VirtualClaim>,
    pub addresses: Vec<AddressObligation>,
}

pub(crate) fn value_codes(params: &TwistStageParams) -> Result<Vec<u32>, String> {
    if params.prior_row_low {
        return Err("VS value consumer requires column-low segment tables".into());
    }
    let ids = if params.regs
        && params.p == 2
        && params.a == twist::REGS_A
        && params.d == twist::REGS_D
        && params.inc_code == twist::AUX_INC_REGS
    {
        vec![SegId::Rs1v, SegId::Rs2v, SegId::Rdv]
    } else if !params.regs
        && params.p == 1
        && params.a == twist::RAM_A
        && params.d == twist::RAM_D
        && params.inc_code == twist::AUX_INC_RAM
    {
        vec![SegId::RamR, SegId::RamWv]
    } else {
        return Err("VS claim routed to incompatible Twist consumer".into());
    };
    Ok(ids.into_iter().map(SegId::code).collect())
}

fn incoming_point<'a>(
    claim: &'a VirtualClaim,
    n: usize,
    width: usize,
) -> Result<(&'a [F256], &'a [F256]), String> {
    if n > 24 || claim.point.len() != n + width {
        return Err("incoming VS claim dimension".into());
    }
    Ok((&claim.point[n..], &claim.point[..n]))
}

/// Consume one or more register/RAM value claims at their shared VS point.
/// A separate call is valid for later requests at a different cycle point.
/// Incoming values are checked against the *verified* I2/I3 initial claims;
/// no label, echoed point or standalone unit-test verdict discharges a claim.
pub fn verify_twist_values(
    tr: &mut Transcript,
    params: &TwistStageParams,
    incoming: &[VirtualClaim],
    proof: &TwistStageProof,
) -> Result<TwistResiduals, String> {
    let codes = value_codes(params)?;
    let first = incoming
        .first()
        .ok_or("missing incoming Twist value claim")?;
    let (q, r_j) = incoming_point(first, params.n, 6)?;
    let mut seen = Vec::new();
    for claim in incoming {
        let PolyId::Segment(code) = claim.poly else {
            return Err("Twist value input is not a witness segment".into());
        };
        if !codes.contains(&code) || seen.contains(&code) || claim.point != first.point {
            return Err("Twist consumer/code/point mismatch".into());
        }
        seen.push(code);
    }
    let checked = twist::twist_stage_verify_at(tr, params, &codes, proof, q, r_j)?;
    for claim in incoming {
        let PolyId::Segment(code) = claim.poly else {
            unreachable!()
        };
        let slot = codes.iter().position(|&c| c == code).unwrap();
        if proof.prior[slot] != claim.value {
            return Err("Twist does not prove incoming virtual value".into());
        }
    }
    let mut pcs = Vec::new();
    for StageClaim { code, point, value } in checked.claims {
        // Every prior was proved by I2/I3; none is opened against a virtual
        // segment. Unrequested, proved priors do not create new obligations.
        if codes.contains(&code) {
            continue;
        }
        pcs.push(VirtualClaim {
            poly: PolyId::Aux(code),
            point,
            value,
        });
    }
    let addresses = proof
        .bitbind
        .iter()
        .enumerate()
        .map(|(sequence, bb)| AddressObligation {
            sequence,
            cycle_point: checked.address_points[sequence].clone(),
            bits: bb.bits.clone(),
        })
        .collect();
    let mut ram0 = Vec::new();
    for (i, &value) in proof.ram0_iota.iter().enumerate() {
        let mut point = q.to_vec();
        // This is the canonical C3 zero-tail RAM0 claim, not an extra root.
        let src = if i < params.p {
            &proof.i2[i].rho
        } else {
            &proof.i3.rho
        };
        point.extend_from_slice(&src[..params.log_words.min(params.a)]);
        ram0.push(VirtualClaim {
            poly: PolyId::Ram0,
            point,
            value,
        });
    }
    Ok(TwistResiduals {
        pcs,
        ram0,
        addresses,
    })
}

fn segment_column_claim(
    layout: &Layout,
    seg: SegId,
    local_column: usize,
    cycle: &[F256],
    value: F256,
) -> Result<VirtualClaim, String> {
    let column = layout.col_base(seg) + local_column as u64;
    let cube = layout
        .seg_subcubes()
        .into_iter()
        .find(|sc| {
            sc.id == Some(seg) && column >= sc.start && column < sc.start + (1u64 << sc.log_len)
        })
        .ok_or("consumer column outside segment")?;
    let local = column - cube.start;
    let mut point = (0..cube.log_len)
        .map(|i| {
            if (local >> i) & 1 == 1 {
                F256::ONE
            } else {
                F256::ZERO
            }
        })
        .collect::<Vec<_>>();
    point.extend_from_slice(cycle);
    Ok(VirtualClaim {
        poly: PolyId::Segment(seg.code()),
        point,
        value,
    })
}

/// Consume ShiftOut without opening it. The source and Fetch selector claims
/// remain obligations for Twist/Shout (or a source-faithful direct source).
/// Returned points follow the component's column-low table convention.
pub fn verify_shift_output(
    tr: &mut Transcript,
    layout: &Layout,
    incoming: &VirtualClaim,
    proof: &ShiftStageProof,
) -> Result<Vec<VirtualClaim>, String> {
    if incoming.poly != PolyId::Segment(SegId::ShiftOut.code()) {
        return Err("RouterShift consumer/code mismatch".into());
    }
    let n = layout.log_t as usize;
    let (r_o, r_j) = incoming_point(incoming, n, 6)?;
    if proof.y_claim != incoming.value {
        return Err("RouterShift does not prove incoming virtual value".into());
    }
    let checks = router::shift_stage_verify_at(tr, n, proof, r_o, r_j)?;
    let mut point = checks.rho[8..14].to_vec();
    point.extend_from_slice(&checks.rho[21..]);
    let mut out = vec![VirtualClaim {
        poly: PolyId::Segment(SegId::Rs1v.code()),
        point,
        value: checks.rs1v_claim,
    }];
    for (base, lanes) in [
        (98 + 2 * layout.a_rom, checks.hlo_lanes),
        (114 + 2 * layout.a_rom, checks.hhi_lanes),
    ] {
        for (i, value) in lanes.into_iter().enumerate() {
            out.push(segment_column_claim(
                layout,
                SegId::Fetch,
                base as usize + i,
                &checks.rho[21..],
                value,
            )?);
        }
    }
    Ok(out)
}

/// Explicit component convention conversion for a consumer residual sent back
/// to another VS-style consumer. It changes coordinates, not field or value.
pub fn component_to_vs(claim: &VirtualClaim, rows: usize) -> Result<VirtualClaim, String> {
    if claim.point.len() < rows || rows > 24 {
        return Err("residual point dimension".into());
    }
    let cols = claim.point.len() - rows;
    let mut point = claim.point[cols..].to_vec();
    point.extend_from_slice(&claim.point[..cols]);
    Ok(VirtualClaim {
        poly: claim.poly,
        point,
        value: claim.value,
    })
}

/// Final residual boundary: all virtual witness segments must have been
/// consumed, and every remaining target must occur in the canonical public
/// committed-component geometry supplied by the PCS owner. The PCS builder
/// must separately enforce this exclusion on actual G bytes, before cmG.
pub fn check_final_residuals(
    claims: &[VirtualClaim],
    committed: &[(PolyId, usize)],
) -> Result<(), String> {
    for &(poly, _) in committed {
        if let PolyId::Segment(code) = poly {
            if !SegId::from_code(code).is_some_and(is_direct_segment) {
                return Err("virtual/unknown segment present in committed public geometry".into());
            }
        }
    }
    for c in claims {
        if let PolyId::Segment(code) = c.poly {
            let id = SegId::from_code(code).ok_or("unknown residual segment")?;
            if !is_direct_segment(id) {
                return Err("virtual segment reached terminal PCS boundary".into());
            }
        }
        if !committed.contains(&(c.poly, c.point.len())) {
            return Err("residual target absent from committed public geometry".into());
        }
    }
    Ok(())
}
