```rust
//! Exact-input virtual consumers. A verified reduction replaces a particular
//! input claim with output claims; those outputs still require authentication.
//! No receipt here establishes a PCS opening or full-system soundness.
//!
//! State prefix consumer: In(j,b)=I(b)+sum_{k<j} Inc(k,b), and Out uses
//! k<=j, in characteristic two. Inc is a DIRECT committed segment. The
//! verifier receives neither the trace nor the program. Its public initial
//! image must be derived from the trusted VK, never from the proof.

use crate::{dom, ChallengeSource, PolyId, ScBridge, SegmentLayout, VirtualClaim};
use mfield::tower256::F256;
use mpoly::{eq_points256, eq_table256};
use msumcheck::{BitTab, CFactor, SumcheckVerifier};
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsumerError {
    Shape,
    InputIdentity,
    MissingConsumer(usize),
    ReceiptIdentity(usize),
    UnusedReceipt,
    Sumcheck(msumcheck::SumcheckError),
}

impl From<msumcheck::SumcheckError> for ConsumerError {
    fn from(e: msumcheck::SumcheckError) -> Self {
        Self::Sumcheck(e)
    }
}

/// Public, verifier-owned definition of one state segment. Points use the VS
/// order [cycle, column]; the proof sums over [column, cycle]. All coordinates
/// and terminal values stay in F256, including their high halves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefixState {
    output: PolyId,
    increment: PolyId,
    log_cycles: usize,
    log_width: usize,
    initial: Vec<u8>,
    inclusive: bool,
}

#[derive(Clone, Debug)]
pub struct PrefixProof {
    pub rounds: Vec<Vec<F256>>,
    pub increment_value: F256,
}

/// Sealed evidence of a checked reduction. Every output still needs
/// authentication; only consumer verification constructs this type.
#[derive(Clone, Debug)]
pub struct ReductionReceipt {
    pub(crate) spec: CheckedSpec,
    pub(crate) input: VirtualClaim,
    pub(crate) outputs: Vec<VirtualClaim>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CheckedSpec {
    Prefix(PrefixState),
    Store(crate::store_consumer::StoreRouter),
    Projection(crate::projection_consumer::Projection),
}

impl ReductionReceipt {
    /// Legacy one-leaf accessor. A multi-leaf reduction must use outputs()
    /// so an integration cannot silently discard six of a store's leaves.
    pub fn output(&self) -> &VirtualClaim {
        assert_eq!(self.outputs.len(), 1, "authenticate every consumer output");
        &self.outputs[0]
    }
    pub fn outputs(&self) -> &[VirtualClaim] {
        &self.outputs
    }
    /// Exact source subcube identities for a projection receipt. These
    /// verifier-derived identities disambiguate equal-width splits. A PCS
    /// adapter must authenticate the specified subcube, never infer it from
    /// just (PolyId, point length). Legacy consumers have no such accessor.
    pub fn projection_residuals(&self) -> Option<Vec<(crate::Segment, VirtualClaim)>> {
        if let CheckedSpec::Projection(spec)=&self.spec {
            Some(spec.targets().into_iter().zip(self.outputs.iter().cloned()).collect())
        } else { None }
    }

}

fn same_claim(a: &VirtualClaim, b: &VirtualClaim) -> bool {
    a.poly == b.poly && a.point == b.point && a.value == b.value
}

pub(crate) fn poly_words(id: PolyId) -> [u64; 2] {
    match id {
        PolyId::Segment(i) => [0, i as u64],
        PolyId::Aux(i) => [1, i as u64],
        PolyId::MosaicG(i) => [2, i as u64],
        PolyId::Rom(i) => [3, i as u64],
        PolyId::Ram0 => [4, 0],
        PolyId::Packed(i) => [5, i as u64],
    }
}

/// MLE in k of sum_{j>k} eq(r,j), or j>=k. The high-to-low comparator
/// partitions by the highest differing bit. This is O(log T), and is checked
/// against independent Boolean-cube enumeration in the property suite.
pub fn prefix_weight(r: &[F256], k: &[F256], inclusive: bool) -> Result<F256, ConsumerError> {
    if r.len() != k.len() {
        return Err(ConsumerError::Shape);
    }
    let mut equal = F256::ONE;
    let mut greater = F256::ZERO;
    for i in (0..r.len()).rev() {
        greater = greater + equal * r[i] * (F256::ONE + k[i]);
        equal = equal * (F256::ONE + r[i] + k[i]);
    }
    Ok(if inclusive { greater + equal } else { greater })
}

impl PrefixState {
    pub fn new(
        output: PolyId,
        increment: PolyId,
        log_cycles: usize,
        log_width: usize,
        initial: Vec<u8>,
        inclusive: bool,
    ) -> Result<Self, ConsumerError> {
        if output == increment
            || log_cycles > 24
            || log_width > 8
            || initial.len() != (1usize << log_width)
            || initial.iter().any(|&b| b > 1)
        {
            return Err(ConsumerError::Shape);
        }
        Ok(Self {
            output,
            increment,
            log_cycles,
            log_width,
            initial,
            inclusive,
        })
    }

    pub fn num_rounds(&self) -> usize {
        self.log_cycles + self.log_width
    }

    /// Canonical standalone payload, no internal length words: exactly three
    /// F256 coefficients per degree-two round, then one F256 terminal.
    pub fn proof_bytes(&self) -> usize {
        96 * self.num_rounds() + 32
    }

    fn check_input(&self, c: &VirtualClaim) -> Result<(), ConsumerError> {
        if c.poly != self.output || c.point.len() != self.num_rounds() {
            return Err(ConsumerError::InputIdentity);
        }
        Ok(())
    }

    fn initial_value(&self, point: &[F256]) -> F256 {
        let weights = eq_table256(&point[self.log_cycles..]);
        self.initial
            .iter()
            .zip(weights)
            .fold(F256::ZERO, |v, (&b, w)| if b == 1 { v + w } else { v })
    }

    fn bind<S: ChallengeSource>(&self, ts: &mut S, input: &VirtualClaim) {
        let mut shape = vec![
            self.log_cycles as u64,
            self.log_width as u64,
            self.inclusive as u64,
        ];
        shape.extend(poly_words(self.output));
        shape.extend(poly_words(self.increment));
        shape.extend(self.initial.iter().map(|&b| b as u64));
        let mut values = input.point.clone();
        values.push(input.value);
        msumcheck::absorb_frame(
            &mut ScBridge { inner: ts },
            dom::VS_INNER,
            b"virtual-state-prefix-input-v1",
            &shape,
            0,
            &values,
        );
    }

    fn terminal<S: ChallengeSource>(&self, ts: &mut S, value: F256) {
        msumcheck::absorb_frame(
            &mut ScBridge { inner: ts },
            dom::VS_INNER,
            b"virtual-state-prefix-terminal-v1",
            &[self.num_rounds() as u64],
            self.num_rounds() as u64,
            &[value],
        );
    }

    /// Inc's table order is column + (cycle << log_width), the existing PCS
    /// component order. This prover never receives or commits a state table.
    pub fn prove<S: ChallengeSource>(
        &self,
        input: &VirtualClaim,
        increments: Arc<BitTab>,
        ts: &mut S,
    ) -> Result<PrefixProof, ConsumerError> {
        self.check_input(input)?;
        if increments.bits != (1usize << self.num_rounds()) {
            return Err(ConsumerError::Shape);
        }
        let eqj = eq_table256(&input.point[..self.log_cycles]);
        let mut tail = F256::ZERO;
        let mut weights = vec![F256::ZERO; eqj.len()];
        for k in (0..eqj.len()).rev() {
            weights[k] = if self.inclusive { tail + eqj[k] } else { tail };
            tail = tail + eqj[k];
        }
        self.bind(ts, input);
        let factors = vec![
            CFactor::tab8p(increments, (0..self.num_rounds()).collect()),
            CFactor::Eq {
                pt: input.point[self.log_cycles..].to_vec(),
                pos: (0..self.log_width).collect(),
                scalar: F256::ONE,
            },
            CFactor::Tab {
                src: Arc::new(weights),
                pos: (self.log_width..self.num_rounds()).collect(),
            },
        ];
        let (rounds, finals) = msumcheck::prove_compact(
            vec![factors],
            self.num_rounds(),
            &mut ScBridge { inner: ts },
            dom::VS_INNER,
            crate::engine_threads(),
        )?;
        let proof = PrefixProof {
            rounds,
            increment_value: finals[0][0],
        };
        self.terminal(ts, proof.increment_value);
        Ok(proof)
    }

    pub fn verify<S: ChallengeSource>(
        &self,
        input: &VirtualClaim,
        proof: &PrefixProof,
        ts: &mut S,
    ) -> Result<ReductionReceipt, ConsumerError> {
        self.check_input(input)?;
        if proof.rounds.len() != self.num_rounds() {
            return Err(ConsumerError::Shape);
        }
        self.bind(ts, input);
        let mut verifier = SumcheckVerifier::new(
            input.value + self.initial_value(&input.point),
            self.num_rounds(),
        );
        for p in &proof.rounds {
            verifier.round_with(&mut ScBridge { inner: ts }, dom::VS_INNER, p, 2)?;
        }
        let rho = &verifier.challenges;
        let final_value = proof.increment_value
            * eq_points256(&input.point[self.log_cycles..], &rho[..self.log_width])
            * prefix_weight(
                &input.point[..self.log_cycles],
                &rho[self.log_width..],
                self.inclusive,
            )?;
        verifier.final_check(final_value)?;
        self.terminal(ts, proof.increment_value);
        let mut point = rho[self.log_width..].to_vec();
        point.extend_from_slice(&rho[..self.log_width]);
        Ok(ReductionReceipt {
            spec: CheckedSpec::Prefix(self.clone()),
            input: input.clone(),
            outputs: vec![VirtualClaim {
                poly: self.increment,
                point,
                value: proof.increment_value,
            }],
        })
    }

    pub fn encode(&self, proof: &PrefixProof) -> Result<Vec<u8>, ConsumerError> {
        if proof.rounds.len() != self.num_rounds() || proof.rounds.iter().any(|p| p.len() != 3) {
            return Err(ConsumerError::Shape);
        }
        let mut bytes = Vec::with_capacity(self.proof_bytes());
        for v in proof
            .rounds
            .iter()
            .flatten()
            .chain(std::iter::once(&proof.increment_value))
        {
            bytes.extend_from_slice(&v.canonical_bytes());
        }
        Ok(bytes)
    }

    pub fn decode(&self, bytes: &[u8]) -> Result<PrefixProof, ConsumerError> {
        if bytes.len() != self.proof_bytes() {
            return Err(ConsumerError::Shape);
        }
        let mut values = bytes
            .chunks_exact(32)
            .map(|b| F256::from_canonical_bytes(b.try_into().unwrap()));
        let rounds = (0..self.num_rounds())
            .map(|_| values.by_ref().take(3).collect())
            .collect();
        Ok(PrefixProof {
            rounds,
            increment_value: values.next().unwrap(),
        })
    }
}

/// A complete verifier-owned route registry. Pending routes always reject;
/// this prevents a missing computing argument from becoming a PCS fallback.
#[derive(Clone, Debug)]
pub enum SegmentRoute {
    Direct,
    PrefixState(PrefixState),
    Store(crate::store_consumer::StoreRouter),
    Projection(crate::projection_consumer::Projection),
    Pending(String),
}

#[derive(Clone, Debug)]
pub struct ConsumerPlan {
    layout: SegmentLayout,
    log_cycles: usize,
    routes: Vec<SegmentRoute>,
}

pub struct PendingOpenings {
    pub direct: Vec<VirtualClaim>,
    pub consumer_outputs: Vec<VirtualClaim>,
}

impl ConsumerPlan {
    /// Routes parallel NON-PADDING subcubes, not PolyId codes: decomposed
    /// segments can repeat both the code and the local dimension.
    pub fn new(
        layout: &SegmentLayout,
        log_cycles: usize,
        routes: Vec<SegmentRoute>,
    ) -> Result<Self, ConsumerError> {
        // SegmentLayout has public fields. Refuse malformed shifts/totals
        // before delegating to the legacy constructor.
        let mut total = 0u64;
        for seg in &layout.segments {
            if seg.log_len >= 63 {
                return Err(ConsumerError::Shape);
            }
            total = total
                .checked_add(1u64 << seg.log_len)
                .ok_or(ConsumerError::Shape)?;
        }
        crate::SegmentLayout::new(layout.segments.clone()).map_err(|_| ConsumerError::Shape)?;
        if routes.len() != layout.segments.iter().filter(|s| !s.padding).count() || log_cycles > 24
        {
            return Err(ConsumerError::Shape);
        }
        for (segment, route) in layout.segments.iter().filter(|s| !s.padding).zip(&routes) {
            if let SegmentRoute::Projection(spec) = route {
                spec.check_layout(layout, log_cycles, segment, &routes)?;
            }
            if let SegmentRoute::Store(spec) = route {
                spec.check_layout(layout, log_cycles, segment, &routes)?;
            }
            if let SegmentRoute::PrefixState(spec) = route {
                let leaves: Vec<_> = layout
                    .segments
                    .iter()
                    .filter(|s| !s.padding)
                    .zip(&routes)
                    .filter(|(s, _)| s.id == spec.increment)
                    .collect();
                if spec.output != segment.id
                    || spec.log_width != segment.log_len
                    || spec.log_cycles != log_cycles
                    // PrefixState defines the WHOLE output polynomial. A
                    // decomposed segment needs a subcube-aware consumer;
                    // matching a repeated code and dimension is insufficient.
                    || layout.segments.iter().filter(|s| !s.padding && s.id == segment.id).count() != 1
                    || leaves.len() != 1
                    || leaves[0].0.log_len != spec.log_width
                    || !matches!(leaves[0].1, SegmentRoute::Direct)
                {
                    return Err(ConsumerError::Shape);
                }
            }
        }
        Ok(Self {
            layout: layout.clone(),
            log_cycles,
            routes,
        })
    }

    pub fn resolve(
        &self,
        inputs: &[VirtualClaim],
        receipts: &[(usize, ReductionReceipt)],
    ) -> Result<PendingOpenings, ConsumerError> {
        if inputs.len() != self.routes.len() {
            return Err(ConsumerError::Shape);
        }
        let mut used = vec![false; receipts.len()];
        let mut result = PendingOpenings {
            direct: vec![],
            consumer_outputs: vec![],
        };
        for (slot, ((seg, route), input)) in self
            .layout
            .segments
            .iter()
            .filter(|s| !s.padding)
            .zip(&self.routes)
            .zip(inputs)
            .enumerate()
        {
            if input.poly != seg.id || input.point.len() != self.log_cycles + seg.log_len {
                return Err(ConsumerError::InputIdentity);
            }
            match route {
                SegmentRoute::Direct => result.direct.push(input.clone()),
                SegmentRoute::Pending(_) => return Err(ConsumerError::MissingConsumer(slot)),
                SegmentRoute::PrefixState(_) | SegmentRoute::Store(_) | SegmentRoute::Projection(_) => {
                    let matches: Vec<_> = receipts
                        .iter()
                        .enumerate()
                        .filter(|(_, (s, _))| *s == slot)
                        .collect();
                    if matches.len() != 1 {
                        return Err(ConsumerError::MissingConsumer(slot));
                    }
                    let (index, (_, receipt)) = matches[0];
                    let correct_spec = match (route, &receipt.spec) {
                        (SegmentRoute::PrefixState(a), CheckedSpec::Prefix(b)) => a == b,
                        (SegmentRoute::Store(a), CheckedSpec::Store(b)) => a == b,
                        (SegmentRoute::Projection(a), CheckedSpec::Projection(b)) => a == b,
                        _ => false,
                    };
                    if !correct_spec || !same_claim(&receipt.input, input) {
                        return Err(ConsumerError::ReceiptIdentity(slot));
                    }
                    used[index] = true;
                    result
                        .consumer_outputs
                        .extend(receipt.outputs.iter().cloned());
                }
            }
        }
        if used.iter().any(|&u| !u) {
            return Err(ConsumerError::UnusedReceipt);
        }
        Ok(result)
    }
}
```
