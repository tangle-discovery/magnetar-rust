```rust
//! Exact VirtualSpartan RamWv consumer. On Boolean cycles, Y = enable *
//! (old + RouterStore(old, source, width, offset)). No Y table or Y
//! commitment enters this argument. All remaining claims name direct
//! subcubes, including the split LowBits and Flags segments.
use crate::consumer::{poly_words, CheckedSpec, ConsumerError, ReductionReceipt, SegmentRoute};
use crate::{dom, ChallengeSource, PolyId, ScBridge, Segment, SegmentLayout, VirtualClaim};
use mfield::tower256::F256;
use mpoly::{eq_points256, eq_table256};
use msumcheck::{BitTab, CFactor, SumcheckVerifier};
use std::sync::Arc;

/// Verifier-owned local column in one EXACT direct subcube. The suffix is
/// checked against the layout, never accepted from a serialized proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColumnTarget {
    pub(crate) poly: PolyId,
    pub(crate) log_width: usize,
    pub(crate) suffix: u64,
    pub(crate) column: usize,
}
impl ColumnTarget {
    pub fn new(
        poly: PolyId,
        log_width: usize,
        suffix: u64,
        column: usize,
    ) -> Result<Self, ConsumerError> {
        if log_width > 8 || column >= 1usize << log_width {
            return Err(ConsumerError::Shape);
        }
        Ok(Self {
            poly,
            log_width,
            suffix,
            column,
        })
    }
    pub(crate) fn claim(&self, cycle: &[F256], value: F256) -> VirtualClaim {
        let mut point = cycle.to_vec();
        point.extend(
            (0..self.log_width).map(|b| F256::from_k(mfield::K(((self.column >> b) & 1) as u128))),
        );
        VirtualClaim {
            poly: self.poly,
            point,
            value,
        }
    }
    pub(crate) fn words(&self) -> Vec<u64> {
        let mut w = poly_words(self.poly).to_vec();
        w.extend([self.log_width as u64, self.suffix, self.column as u64]);
        w
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreRouter {
    output: PolyId,
    source: PolyId,
    log_cycles: usize,
    low: [ColumnTarget; 5],
    enable: ColumnTarget,
}
#[derive(Clone, Debug)]
pub struct StoreProof {
    pub rounds: Vec<Vec<F256>>,
    /// StoreCopy(u,j), five LowBits columns, Flags.store_en.
    pub terminal: [F256; 7],
}
/// Prover-only direct data. No output table, output scalar or virtual
/// value can replace any one of these factors.
pub struct StoreInputs {
    pub source: Arc<BitTab>,
    pub low: [Arc<BitTab>; 5],
    pub enable: Arc<BitTab>,
}

// Cube order: h[0..2], u[2..9], offset[9..12], cycle[12..12+n].
// This matches the existing RouterStore argument's public routing.
fn routing_support(ro: &[F256], old_only: bool) -> Vec<(u64, F256)> {
    let weights = eq_table256(ro);
    let mut out = Vec::new();
    if old_only {
        for (u, w) in weights.into_iter().enumerate() {
            if w != F256::ZERO {
                out.push(((u << 2) as u64, w));
            }
        }
    } else {
        for h in 0..4 {
            for a in 0..8 {
                for o in (8 * a)..(8 * a + (8usize << h)).min(64) {
                    for u in [o, 64 + o - 8 * a] {
                        if weights[o] != F256::ZERO {
                            out.push(((h | u << 2 | a << 9) as u64, weights[o]));
                        }
                    }
                }
            }
        }
    }
    out.sort_unstable_by_key(|&(i, _)| i);
    out
}
fn eval_support(support: &[(u64, F256)], point: &[F256]) -> F256 {
    let eq = eq_table256(point);
    support
        .iter()
        .fold(F256::ZERO, |v, &(i, w)| v + eq[i as usize] * w)
}

impl StoreRouter {
    pub fn new(
        output: PolyId,
        source: PolyId,
        log_cycles: usize,
        low: [ColumnTarget; 5],
        enable: ColumnTarget,
    ) -> Result<Self, ConsumerError> {
        if output == source
            || log_cycles > 24
            || low.iter().chain([&enable]).any(|c| c.poly == output)
            || low
                .iter()
                .enumerate()
                .any(|(i, c)| low[..i].contains(c) || c == &enable)
        {
            return Err(ConsumerError::Shape);
        }
        Ok(Self {
            output,
            source,
            log_cycles,
            low,
            enable,
        })
    }
    pub fn num_rounds(&self) -> usize {
        12 + self.log_cycles
    }
    pub fn degree(&self, round: usize) -> usize {
        if round < 12 {
            2
        } else {
            8
        }
    }
    pub fn proof_bytes(&self) -> usize {
        32 * (12 * 3 + self.log_cycles * 9 + 7)
    }
    fn check_input(&self, input: &VirtualClaim) -> Result<(), ConsumerError> {
        if input.poly != self.output || input.point.len() != self.log_cycles + 6 {
            return Err(ConsumerError::InputIdentity);
        }
        Ok(())
    }
    pub(crate) fn check_layout(
        &self,
        layout: &SegmentLayout,
        n: usize,
        segment: &Segment,
        routes: &[SegmentRoute],
    ) -> Result<(), ConsumerError> {
        let cubes: Vec<_> = layout.segments.iter().filter(|s| !s.padding).collect();
        if self.log_cycles != n
            || segment.id != self.output
            || segment.log_len != 6
            || cubes.iter().filter(|s| s.id == self.output).count() != 1
        {
            return Err(ConsumerError::Shape);
        }
        let direct = |poly, k, suffix: Option<u64>| {
            let matches: Vec<_> = cubes
                .iter()
                .enumerate()
                .filter(|(_, s)| s.id == poly && s.log_len == k)
                .collect();
            matches.len() == 1
                && matches!(routes[matches[0].0], SegmentRoute::Direct)
                && suffix.is_none_or(|v| matches[0].1.suffix == v)
        };
        if !direct(self.source, 7, None)
            || self
                .low
                .iter()
                .chain([&self.enable])
                .any(|c| !direct(c.poly, c.log_width, Some(c.suffix)))
        {
            return Err(ConsumerError::Shape);
        }
        Ok(())
    }
    fn bind<S: ChallengeSource>(&self, ts: &mut S, input: &VirtualClaim) {
        let mut shape = vec![self.log_cycles as u64, 6, 7, 12, 2, 8];
        shape.extend(poly_words(self.output));
        shape.extend(poly_words(self.source));
        for c in self.low.iter().chain([&self.enable]) {
            shape.extend(c.words());
        }
        let mut values = input.point.clone();
        values.push(input.value);
        msumcheck::absorb_frame(
            &mut ScBridge { inner: ts },
            dom::ROUTER,
            b"virtual-store-exact-input-v1",
            &shape,
            0,
            &values,
        );
    }
    fn terminal<S: ChallengeSource>(&self, ts: &mut S, values: &[F256; 7]) {
        msumcheck::absorb_frame(
            &mut ScBridge { inner: ts },
            dom::ROUTER,
            b"virtual-store-direct-terminals-v1",
            &[self.num_rounds() as u64, 7],
            self.num_rounds() as u64,
            values,
        );
    }
    pub fn prove<S: ChallengeSource>(
        &self,
        input: &VirtualClaim,
        data: &StoreInputs,
        ts: &mut S,
    ) -> Result<StoreProof, ConsumerError> {
        self.check_input(input)?;
        let rows = 1usize << self.log_cycles;
        if data.source.bits != rows * 128
            || data
                .low
                .iter()
                .chain([&data.enable])
                .any(|t| t.bits != rows)
        {
            return Err(ConsumerError::Shape);
        }
        self.bind(ts, input);
        let cycle: Vec<usize> = (12..self.num_rounds()).collect();
        let x = CFactor::tab8p(
            data.source.clone(),
            (2..9).chain(cycle.iter().copied()).collect(),
        );
        let eqj = CFactor::Eq {
            pt: input.point[..self.log_cycles].to_vec(),
            pos: cycle.clone(),
            scalar: F256::ONE,
        };
        let public = |old_only| CFactor::Sparse8 {
            sup: Arc::new(routing_support(&input.point[self.log_cycles..], old_only)),
            pos: (0..12).collect(),
        };
        let mut routed = vec![
            eqj.clone(),
            x.clone(),
            CFactor::tab8p(data.enable.clone(), cycle.clone()),
        ];
        // Each selector is 1 + h_bit + width_bit(j), or
        // 1 + offset_bit + low_bit(j). Build its exact small table.
        let selector_positions = [9, 10, 11, 0, 1];
        for b in 0..5 {
            let mut table = BitTab::zeroed(rows * 2);
            for j in 0..rows {
                let bit = data.low[b].bit(j);
                table.set_bit((j << 1) | bit as usize);
            }
            routed.push(CFactor::tab8p(
                Arc::new(table),
                std::iter::once(selector_positions[b])
                    .chain(cycle.iter().copied())
                    .collect(),
            ));
        }
        routed.push(public(false));
        let old = vec![
            eqj,
            x,
            CFactor::tab8p(data.enable.clone(), cycle),
            public(true),
        ];
        let mut capture = Capture {
            inner: ts,
            points: Vec::new(),
        };
        let (rounds, finals) = msumcheck::prove_compact(
            vec![routed, old],
            self.num_rounds(),
            &mut capture,
            dom::ROUTER,
            crate::engine_threads(),
        )?;
        if capture.points.len() != self.num_rounds()
            || rounds
                .iter()
                .enumerate()
                .any(|(i, p)| p.len() != self.degree(i) + 1)
            || finals[0][1] != finals[1][1]
        {
            return Err(ConsumerError::Shape);
        }
        let mut terminal = [F256::ZERO; 7];
        terminal[0] = finals[0][1];
        terminal[6] = finals[0][2];
        for b in 0..5 {
            terminal[b + 1] = finals[0][3 + b] + F256::ONE + capture.points[selector_positions[b]];
        }
        let proof = StoreProof { rounds, terminal };
        self.terminal(capture.inner, &proof.terminal);
        Ok(proof)
    }

    pub fn verify<S: ChallengeSource>(
        &self,
        input: &VirtualClaim,
        proof: &StoreProof,
        ts: &mut S,
    ) -> Result<ReductionReceipt, ConsumerError> {
        self.check_input(input)?;
        if proof.rounds.len() != self.num_rounds()
            || proof
                .rounds
                .iter()
                .enumerate()
                .any(|(i, p)| p.len() != self.degree(i) + 1)
        {
            return Err(ConsumerError::Shape);
        }
        self.bind(ts, input);
        let mut sv = SumcheckVerifier::new(input.value, self.num_rounds());
        for (i, p) in proof.rounds.iter().enumerate() {
            sv.round_with(&mut ScBridge { inner: ts }, dom::ROUTER, p, self.degree(i))?;
        }
        let r = &sv.challenges;
        let v = &proof.terminal;
        let mut selector = v[6];
        for (b, p) in [9, 10, 11, 0, 1].iter().enumerate() {
            selector = selector * (F256::ONE + r[*p] + v[b + 1]);
        }
        let ro = &input.point[self.log_cycles..];
        let routed = eval_support(&routing_support(ro, false), &r[..12]);
        let old = eval_support(&routing_support(ro, true), &r[..12]);
        sv.final_check(
            eq_points256(&input.point[..self.log_cycles], &r[12..])
                * v[0]
                * (v[6] * old + selector * routed),
        )?;
        self.terminal(ts, v);
        let mut source_point = r[12..].to_vec();
        source_point.extend_from_slice(&r[2..9]);
        let mut outputs = vec![VirtualClaim {
            poly: self.source,
            point: source_point,
            value: v[0],
        }];
        outputs.extend(
            self.low
                .iter()
                .enumerate()
                .map(|(b, c)| c.claim(&r[12..], v[b + 1])),
        );
        outputs.push(self.enable.claim(&r[12..], v[6]));
        Ok(ReductionReceipt {
            spec: CheckedSpec::Store(self.clone()),
            input: input.clone(),
            outputs,
        })
    }
    pub fn encode(&self, proof: &StoreProof) -> Result<Vec<u8>, ConsumerError> {
        if proof.rounds.len() != self.num_rounds()
            || proof
                .rounds
                .iter()
                .enumerate()
                .any(|(i, p)| p.len() != self.degree(i) + 1)
        {
            return Err(ConsumerError::Shape);
        }
        Ok(proof
            .rounds
            .iter()
            .flatten()
            .chain(&proof.terminal)
            .flat_map(|v| v.canonical_bytes())
            .collect())
    }
    pub fn decode(&self, bytes: &[u8]) -> Result<StoreProof, ConsumerError> {
        if bytes.len() != self.proof_bytes() {
            return Err(ConsumerError::Shape);
        }
        let mut values = bytes
            .chunks_exact(32)
            .map(|b| F256::from_canonical_bytes(b.try_into().unwrap()));
        let rounds = (0..self.num_rounds())
            .map(|i| values.by_ref().take(self.degree(i) + 1).collect())
            .collect();
        let terminal = std::array::from_fn(|_| values.next().unwrap());
        Ok(StoreProof { rounds, terminal })
    }
}

// Records only actual F256 draws. The transcript remains the caller's;
// this adapter has no point-selection or scalar-truncation authority.
struct Capture<'a, S> {
    inner: &'a mut S,
    points: Vec<F256>,
}
impl<S: ChallengeSource> msumcheck::ChallengeSource for Capture<'_, S> {
    fn absorb_bytes(&mut self, dom: u32, bytes: &[u8]) {
        self.inner.absorb_bytes(dom, bytes)
    }
    fn challenge_field(&mut self, dom: u32) -> mfield::K {
        self.inner.challenge_field(dom)
    }
    fn challenge_field256(&mut self, dom: u32) -> F256 {
        let r = self.inner.challenge_field256(dom);
        self.points.push(r);
        r
    }
}
```
