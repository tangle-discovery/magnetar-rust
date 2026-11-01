//! Consume uncommitted StateIn/StateOut evaluations from committed IncState.
//!
//! On Boolean cycles, I(j)=initial+sum_{i<j}D(i) and
//! O(j)=initial+sum_{i<=j}D(i). For a caller-owned cycle point r,
//! I(r)+initial=sum_i LT(i,r)D(i); O uses LT(i,r)+eq(i,r).
//! A degree-two sumcheck leaves one evaluation on the DIRECT increment
//! segment, never an opening of either virtual state segment. The public
//! kernel is evaluated in O(log T), without a state-history table.
//!
//! The caller supplies the complete verifier-owned request list and must
//! discharge every returned claim against its earlier common commitment.
//! Per request the conditional algebraic loss is at most 2*log_T/2^256;
//! this excludes the originating reduction, PCS, extraction and Fiat-Shamir.

use marith::layout::SegId;
use mfield::{tower256::F256 as F, K};
use mhash::{dom, Transcript};
use msumcheck::{SumcheckBuilder, SumcheckVerifier};

/// Points use the segment's PCS order: column coordinates then cycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateRequest {
    pub output: bool,
    pub point: Vec<F>,
    pub value: F,
}

#[derive(Clone, Debug)]
pub struct StateEvaluationProof {
    /// Empty with zero increment_value for an exact public StateIn at j=0.
    pub rounds: Vec<[F; 3]>,
    pub increment_value: F,
}

pub type DirectClaim = (u32, Vec<F>, F);

fn inventory_requests(
    layout: &marith::layout::Layout,
    initial: u32,
    inventory: &mut crate::virtual_consumer::Inventory,
) -> Result<Vec<StateRequest>, String> {
    if layout.a_rom > 30 || initial as u64 >= 1u64 << layout.a_rom {
        return Err("virtual state entry micro-PC outside layout".into());
    }
    let (_, requests) = inventory.take(crate::virtual_consumer::Owner::State)?;
    let n = layout.log_t as usize;
    let columns = (layout.a_rom + 33).next_power_of_two().trailing_zeros() as usize;
    requests
        .iter()
        .map(|r| {
            let output = match r.poly {
                mpoly::PolyId::Segment(c) if c == SegId::StateIn.code() => false,
                mpoly::PolyId::Segment(c) if c == SegId::StateOut.code() => true,
                _ => return Err("virtual state owner identity".into()),
            };
            if r.point.len() != n + columns {
                return Err("virtual state owner point dimensions".into());
            }
            Ok(StateRequest {
                output,
                point: [&r.point[n..], &r.point[..n]].concat(),
                value: r.value,
            })
        })
        .collect()
}

/// Activate the complete state's incoming VS/downstream inventory from
/// the existing direct IncState, without materializing StateIn/StateOut.
pub fn prove_inventory(
    ts: &mut Transcript,
    layout: &marith::layout::Layout,
    initial: u32,
    inventory: &mut crate::virtual_consumer::Inventory,
    witness: &mspartan::WitnessBits,
) -> Result<Vec<StateEvaluationProof>, String> {
    if witness.rows() != 1usize << layout.log_t || witness.w_vars() != layout.total_cols() as usize
    {
        return Err("virtual state owner witness dimensions".into());
    }
    let requests = inventory_requests(layout, initial, inventory)?;
    let base = layout.col_base(SegId::IncState) as usize;
    let width = layout.a_rom + 33;
    let increments: Vec<_> = (0..witness.rows())
        .map(|j| {
            (0..width as usize).fold(0u128, |v, b| v | ((witness.bit(j, base + b) as u128) << b))
        })
        .collect();
    let (proof, claims) = prove(
        ts,
        layout.log_t,
        width,
        initial as u128,
        &increments,
        &requests,
    )?;
    for claim in claims {
        inventory.add_stage(claim)?;
    }
    Ok(proof)
}

pub fn verify_inventory(
    ts: &mut Transcript,
    layout: &marith::layout::Layout,
    initial: u32,
    inventory: &mut crate::virtual_consumer::Inventory,
    proofs: &[StateEvaluationProof],
) -> Result<(), String> {
    let requests = inventory_requests(layout, initial, inventory)?;
    for claim in verify(
        ts,
        layout.log_t,
        layout.a_rom + 33,
        initial as u128,
        &requests,
        proofs,
    )? {
        inventory.add_stage(claim)?;
    }
    Ok(())
}

fn geometry(log_t: u32, width: u32, initial: u128) -> Result<usize, String> {
    if log_t > 24 || width == 0 || width > 128 {
        return Err("virtual state geometry outside supported range".into());
    }
    if width < 128 && initial >> width != 0 {
        return Err("virtual state initial value exceeds width".into());
    }
    Ok(width.next_power_of_two().trailing_zeros() as usize)
}

fn fold_word(mut word: u128, weights: &[F]) -> F {
    let mut value = F::ZERO;
    while word != 0 {
        let bit = word.trailing_zeros() as usize;
        value = value + weights[bit];
        word &= word - 1;
    }
    value
}

fn bind_requests(
    ts: &mut Transcript,
    log_t: u32,
    width: u32,
    initial: u128,
    requests: &[StateRequest],
) -> Result<usize, String> {
    let columns = geometry(log_t, width, initial)?;
    if requests.is_empty() || requests.len() > 256 {
        return Err("virtual state request count outside supported range".into());
    }
    if requests
        .iter()
        .any(|r| r.point.len() != columns + log_t as usize)
    {
        return Err("virtual state request point dimensions".into());
    }
    msumcheck::absorb_frame(
        ts,
        dom::TWIST,
        b"virtual-state-requests-v1",
        &[log_t as u64, width as u64, requests.len() as u64],
        0,
        &[F::from_k(K(initial))],
    );
    for (i, r) in requests.iter().enumerate() {
        let mut values = r.point.clone();
        values.push(r.value);
        msumcheck::absorb_frame(
            ts,
            dom::TWIST,
            b"virtual-state-request-v1",
            &[log_t as u64, width as u64, r.output as u64],
            i as u64,
            &values,
        );
    }
    Ok(columns)
}

fn challenge(ts: &mut Transcript, log_t: u32, request: usize, round: usize, coeff: &[F; 3]) -> F {
    msumcheck::absorb_frame(
        ts,
        dom::TWIST,
        b"virtual-state-round-v1",
        &[log_t as u64, request as u64, 2],
        round as u64,
        coeff,
    );
    ts.challenge_field256(dom::TWIST)
}

fn terminal(ts: &mut Transcript, request: usize, value: F) {
    msumcheck::absorb_frame(
        ts,
        dom::TWIST,
        b"virtual-state-terminal-v1",
        &[request as u64],
        0,
        &[value],
    );
}

fn initial_only(request: &StateRequest, columns: usize) -> bool {
    !request.output && request.point[columns..].iter().all(|r| *r == F::ZERO)
}

/// LT(s,r), or LT(s,r)+eq(s,r) for the inclusive output prefix.
pub fn prefix_kernel(s: &[F], r: &[F], output: bool) -> Result<F, String> {
    if s.len() != r.len() {
        return Err("virtual state kernel dimensions".into());
    }
    let less = crate::memshape256::lt_mle(s, r);
    Ok(if output {
        less + mpoly::eq_points256(s, r)
    } else {
        less
    })
}

/// O(T) witness work and scratch per request; no virtual state table is built.
pub fn prove(
    ts: &mut Transcript,
    log_t: u32,
    width: u32,
    initial: u128,
    increments: &[u128],
    requests: &[StateRequest],
) -> Result<(Vec<StateEvaluationProof>, Vec<DirectClaim>), String> {
    let columns = geometry(log_t, width, initial)?;
    if increments.len() != 1usize << log_t
        || (width < 128 && increments.iter().any(|&v| v >> width != 0))
    {
        return Err("virtual state increment witness dimensions or width".into());
    }
    bind_requests(ts, log_t, width, initial, requests)?;
    let mut proofs = Vec::with_capacity(requests.len());
    let mut claims = Vec::with_capacity(requests.len());
    for (index, request) in requests.iter().enumerate() {
        let (column, cycle) = request.point.split_at(columns);
        let weights = mpoly::eq_table256(column);
        if initial_only(request, columns) {
            if request.value != fold_word(initial, &weights) {
                return Err(
                    "virtual state initial request differs from public initial state".into(),
                );
            }
            terminal(ts, index, F::ZERO);
            proofs.push(StateEvaluationProof {
                rounds: Vec::new(),
                increment_value: F::ZERO,
            });
            continue;
        }
        let values: Vec<F> = increments.iter().map(|&v| fold_word(v, &weights)).collect();
        // Suffix sums of eq(r,j) are exactly the Boolean kernel LT(i,r).
        let mut kernel = mpoly::eq_table256(cycle);
        let mut suffix = F::ZERO;
        for v in kernel.iter_mut().rev() {
            let old = *v;
            *v = if request.output { suffix + old } else { suffix };
            suffix = suffix + old;
        }
        let expected = request.value + fold_word(initial, &weights);
        let mut engine = SumcheckBuilder::new256(vec![vec![values, kernel]]);
        if engine.total() != expected {
            return Err(format!(
                "virtual state request {index} differs from increment prefix"
            ));
        }
        let mut check = SumcheckVerifier::new(expected, log_t as usize);
        let mut rounds = Vec::with_capacity(log_t as usize);
        let mut point = Vec::with_capacity(log_t as usize);
        for round in 0..log_t as usize {
            let coeff: [F; 3] = engine
                .round_polynomial()
                .try_into()
                .map_err(|_| "virtual state polynomial dimensions")?;
            check.verify_sum(&coeff, 2).map_err(|e| e.to_string())?;
            let r = challenge(ts, log_t, index, round, &coeff);
            engine.bind(r);
            check.fold(&coeff, r);
            rounds.push(coeff);
            point.push(r);
        }
        let increment_value = engine.finish()[0][0];
        check
            .final_check(increment_value * prefix_kernel(&point, cycle, request.output)?)
            .map_err(|e| e.to_string())?;
        terminal(ts, index, increment_value);
        let mut direct = column.to_vec();
        direct.extend_from_slice(&point);
        claims.push((SegId::IncState.code(), direct, increment_value));
        proofs.push(StateEvaluationProof {
            rounds,
            increment_value,
        });
    }
    Ok((proofs, claims))
}

pub fn verify(
    ts: &mut Transcript,
    log_t: u32,
    width: u32,
    initial: u128,
    requests: &[StateRequest],
    proofs: &[StateEvaluationProof],
) -> Result<Vec<DirectClaim>, String> {
    let columns = geometry(log_t, width, initial)?;
    if proofs.len() != requests.len() {
        return Err("virtual state proof count or round dimensions".into());
    }
    bind_requests(ts, log_t, width, initial, requests)?;
    let mut claims = Vec::with_capacity(requests.len());
    for (index, (request, proof)) in requests.iter().zip(proofs).enumerate() {
        let (column, cycle) = request.point.split_at(columns);
        let initial_value = fold_word(initial, &mpoly::eq_table256(column));
        if initial_only(request, columns) {
            if request.value != initial_value
                || !proof.rounds.is_empty()
                || proof.increment_value != F::ZERO
            {
                return Err(
                    "virtual state noncanonical or incorrect public initial request".into(),
                );
            }
            terminal(ts, index, F::ZERO);
            continue;
        }
        if proof.rounds.len() != log_t as usize {
            return Err("virtual state round dimensions".into());
        }
        let mut check = SumcheckVerifier::new(request.value + initial_value, log_t as usize);
        let mut point = Vec::with_capacity(log_t as usize);
        for (round, coeff) in proof.rounds.iter().enumerate() {
            check.verify_sum(coeff, 2).map_err(|e| e.to_string())?;
            let r = challenge(ts, log_t, index, round, coeff);
            check.fold(coeff, r);
            point.push(r);
        }
        check
            .final_check(proof.increment_value * prefix_kernel(&point, cycle, request.output)?)
            .map_err(|e| e.to_string())?;
        terminal(ts, index, proof.increment_value);
        let mut direct = column.to_vec();
        direct.extend_from_slice(&point);
        claims.push((SegId::IncState.code(), direct, proof.increment_value));
    }
    Ok(claims)
}
