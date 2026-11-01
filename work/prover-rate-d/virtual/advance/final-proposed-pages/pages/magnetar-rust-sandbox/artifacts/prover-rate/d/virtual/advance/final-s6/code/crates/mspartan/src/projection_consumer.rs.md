```rust
//! Exact, full-F256 projections onto directly committed subcubes.
//! Pc uses a projected exclusive prefix of IncState. RamWa uses a gated
//! projection of ALU SUM columns. Neither prover receives an output table.
use crate::consumer::{
    poly_words, prefix_weight, CheckedSpec, ConsumerError, ReductionReceipt, SegmentRoute,
};
use crate::store_consumer::ColumnTarget;
use crate::{dom, ChallengeSource, ScBridge, Segment, SegmentLayout, VirtualClaim};
use mfield::tower256::F256;
use mpoly::{eq_points256, eq_table256};
use msumcheck::{BitTab, CFactor, SumcheckVerifier};
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Operation {
    ExclusivePrefix(Vec<u8>),
    Gated(ColumnTarget),
}

/// Verifier-owned map of (output column, direct source column). Each output
/// column appears at most once; all unlisted columns are identically zero.
/// Both segments name exact subcubes, including their fixed high suffixes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Projection {
    output: Segment,
    source: Segment,
    log_cycles: usize,
    columns: Vec<(usize, usize)>,
    operation: Operation,
}
#[derive(Clone, Debug)]
pub struct ProjectionProof {
    pub rounds: Vec<Vec<F256>>,
    /// One direct source value; a gated projection also carries its gate.
    pub terminal: Vec<F256>,
}
pub struct ProjectionInputs {
    pub source: Arc<BitTab>,
    pub gate: Option<Arc<BitTab>>,
}
impl Projection {
    fn new(
        output: Segment,
        source: Segment,
        log_cycles: usize,
        columns: Vec<(usize, usize)>,
        operation: Operation,
    ) -> Result<Self, ConsumerError> {
        if output.padding
            || source.padding
            || output.id == source.id
            || output.log_len > 8
            || source.log_len > 8
            || log_cycles > 24
            || columns.is_empty()
            || columns.iter().enumerate().any(|(i, &(a, b))| {
                a >= 1usize << output.log_len
                    || b >= 1usize << source.log_len
                    || columns[..i].iter().any(|&(c, _)| c == a)
            })
        {
            return Err(ConsumerError::Shape);
        }
        Ok(Self {
            output,
            source,
            log_cycles,
            columns,
            operation,
        })
    }
    pub fn prefix(
        output: Segment,
        source: Segment,
        log_cycles: usize,
        columns: Vec<(usize, usize)>,
        initial: Vec<u8>,
    ) -> Result<Self, ConsumerError> {
        if source.log_len > 8
            || initial.len() != 1usize << source.log_len
            || initial.iter().any(|&b| b > 1)
        {
            return Err(ConsumerError::Shape);
        }
        Self::new(
            output,
            source,
            log_cycles,
            columns,
            Operation::ExclusivePrefix(initial),
        )
    }
    pub fn gated(
        output: Segment,
        source: Segment,
        log_cycles: usize,
        columns: Vec<(usize, usize)>,
        gate: ColumnTarget,
    ) -> Result<Self, ConsumerError> {
        if gate.poly == output.id {
            return Err(ConsumerError::Shape);
        }
        Self::new(output, source, log_cycles, columns, Operation::Gated(gate))
    }
    pub fn num_rounds(&self) -> usize {
        self.source.log_len + self.log_cycles
    }
    pub fn degree(&self, round: usize) -> usize {
        if matches!(self.operation, Operation::Gated(_)) && round >= self.source.log_len {
            3
        } else {
            2
        }
    }
    fn terminals(&self) -> usize {
        if matches!(self.operation, Operation::Gated(_)) {
            2
        } else {
            1
        }
    }
    pub fn proof_bytes(&self) -> usize {
        32 * ((0..self.num_rounds())
            .map(|i| self.degree(i) + 1)
            .sum::<usize>()
            + self.terminals())
    }
    fn check_input(&self, input: &VirtualClaim) -> Result<(), ConsumerError> {
        if input.poly != self.output.id
            || input.point.len() != self.log_cycles + self.output.log_len
        {
            return Err(ConsumerError::InputIdentity);
        }
        Ok(())
    }
    pub(crate) fn check_layout(
        &self,
        layout: &SegmentLayout,
        n: usize,
        output: &Segment,
        routes: &[SegmentRoute],
    ) -> Result<(), ConsumerError> {
        let cubes: Vec<_> = layout.segments.iter().filter(|s| !s.padding).collect();
        let direct = |id, width, suffix| {
            let m: Vec<_> = cubes
                .iter()
                .enumerate()
                .filter(|(_, s)| s.id == id && s.log_len == width)
                .collect();
            {
                let exact: Vec<_> = m.iter().filter(|(_, s)| s.suffix == suffix).collect();
                exact.len() == 1 && matches!(routes[exact[0].0], SegmentRoute::Direct)
            }
        };
        if n != self.log_cycles
            || *output != self.output
            || cubes.iter().filter(|s| s.id == output.id).count() != 1
            || !direct(self.source.id, self.source.log_len, self.source.suffix)
        {
            return Err(ConsumerError::Shape);
        }
        if let Operation::Gated(c) = &self.operation {
            if !direct(c.poly, c.log_width, c.suffix) {
                return Err(ConsumerError::Shape);
            }
        }
        Ok(())
    }
    pub(crate) fn targets(&self) -> Vec<Segment> {
        let mut out = vec![self.source];
        if let Operation::Gated(c) = &self.operation {
            out.push(Segment {
                id: c.poly,
                log_len: c.log_width,
                suffix: c.suffix,
                padding: false,
            });
        }
        out
    }
    fn kernel(&self, input: &VirtualClaim) -> Vec<F256> {
        let weights = eq_table256(&input.point[self.log_cycles..]);
        let mut kernel = vec![F256::ZERO; 1usize << self.source.log_len];
        for &(output, source) in &self.columns {
            kernel[source] = kernel[source] + weights[output];
        }
        kernel
    }
    fn initial(&self, kernel: &[F256]) -> F256 {
        match &self.operation {
            Operation::ExclusivePrefix(initial) => initial
                .iter()
                .zip(kernel)
                .fold(F256::ZERO, |a, (&b, &w)| if b == 1 { a + w } else { a }),
            Operation::Gated(_) => F256::ZERO,
        }
    }
    fn bind<S: ChallengeSource>(&self, ts: &mut S, input: &VirtualClaim) {
        let mut shape = vec![
            self.log_cycles as u64,
            self.output.log_len as u64,
            self.output.suffix,
            self.source.log_len as u64,
            self.source.suffix,
            self.columns.len() as u64,
        ];
        shape.extend(poly_words(self.output.id));
        shape.extend(poly_words(self.source.id));
        for &(o, s) in &self.columns {
            shape.extend([o as u64, s as u64]);
        }
        match &self.operation {
            Operation::ExclusivePrefix(initial) => {
                shape.push(0);
                shape.extend(initial.iter().map(|&b| b as u64));
            }
            Operation::Gated(c) => {
                shape.push(1);
                shape.extend(c.words());
            }
        }
        let mut values = input.point.clone();
        values.push(input.value);
        msumcheck::absorb_frame(
            &mut ScBridge { inner: ts },
            dom::VS_INNER,
            b"virtual-direct-projection-input-v1",
            &shape,
            0,
            &values,
        );
    }
    fn terminal<S: ChallengeSource>(&self, ts: &mut S, values: &[F256]) {
        msumcheck::absorb_frame(
            &mut ScBridge { inner: ts },
            dom::VS_INNER,
            b"virtual-direct-projection-terminals-v1",
            &[self.num_rounds() as u64, self.terminals() as u64],
            self.num_rounds() as u64,
            values,
        );
    }
    pub fn prove<S: ChallengeSource>(
        &self,
        input: &VirtualClaim,
        data: &ProjectionInputs,
        ts: &mut S,
    ) -> Result<ProjectionProof, ConsumerError> {
        self.check_input(input)?;
        if data.source.bits != 1usize << self.num_rounds()
            || data.gate.as_ref().map(|t| t.bits)
                != if self.terminals() == 2 {
                    Some(1usize << self.log_cycles)
                } else {
                    None
                }
        {
            return Err(ConsumerError::Shape);
        }
        self.bind(ts, input);
        let w = self.source.log_len;
        let cycle: Vec<_> = (w..self.num_rounds()).collect();
        let mut factors = vec![
            CFactor::tab8p(data.source.clone(), (0..self.num_rounds()).collect()),
            CFactor::Tab {
                src: Arc::new(self.kernel(input)),
                pos: (0..w).collect(),
            },
        ];
        match &self.operation {
            Operation::ExclusivePrefix(_) => {
                let eqj = eq_table256(&input.point[..self.log_cycles]);
                let mut tail = F256::ZERO;
                let mut weights = vec![F256::ZERO; eqj.len()];
                for k in (0..eqj.len()).rev() {
                    weights[k] = tail;
                    tail = tail + eqj[k];
                }
                factors.push(CFactor::Tab {
                    src: Arc::new(weights),
                    pos: cycle,
                });
            }
            Operation::Gated(_) => {
                factors.push(CFactor::Eq {
                    pt: input.point[..self.log_cycles].to_vec(),
                    pos: cycle.clone(),
                    scalar: F256::ONE,
                });
                factors.push(CFactor::tab8p(data.gate.as_ref().unwrap().clone(), cycle));
            }
        }
        let (rounds, finals) = msumcheck::prove_compact(
            vec![factors],
            self.num_rounds(),
            &mut ScBridge { inner: ts },
            dom::VS_INNER,
            crate::engine_threads(),
        )?;
        let mut terminal = vec![finals[0][0]];
        if self.terminals() == 2 {
            terminal.push(finals[0][3]);
        }
        let proof = ProjectionProof { rounds, terminal };
        self.check_proof(&proof)?;
        self.terminal(ts, &proof.terminal);
        Ok(proof)
    }
    fn check_proof(&self, p: &ProjectionProof) -> Result<(), ConsumerError> {
        if p.rounds.len() != self.num_rounds()
            || p.terminal.len() != self.terminals()
            || p.rounds
                .iter()
                .enumerate()
                .any(|(i, p)| p.len() != self.degree(i) + 1)
        {
            return Err(ConsumerError::Shape);
        }
        Ok(())
    }
    pub fn verify<S: ChallengeSource>(
        &self,
        input: &VirtualClaim,
        p: &ProjectionProof,
        ts: &mut S,
    ) -> Result<ReductionReceipt, ConsumerError> {
        self.check_input(input)?;
        self.check_proof(p)?;
        self.bind(ts, input);
        let kernel = self.kernel(input);
        let mut sv = SumcheckVerifier::new(input.value + self.initial(&kernel), self.num_rounds());
        for (i, p) in p.rounds.iter().enumerate() {
            sv.round_with(
                &mut ScBridge { inner: ts },
                dom::VS_INNER,
                p,
                self.degree(i),
            )?;
        }
        let r = &sv.challenges;
        let w = self.source.log_len;
        let kr = eq_table256(&r[..w])
            .into_iter()
            .zip(kernel)
            .fold(F256::ZERO, |v, (e, k)| v + e * k);
        let cycle = match &self.operation {
            Operation::ExclusivePrefix(_) => {
                prefix_weight(&input.point[..self.log_cycles], &r[w..], false)?
            }
            Operation::Gated(_) => {
                eq_points256(&input.point[..self.log_cycles], &r[w..]) * p.terminal[1]
            }
        };
        sv.final_check(p.terminal[0] * kr * cycle)?;
        self.terminal(ts, &p.terminal);
        let mut point = r[w..].to_vec();
        point.extend_from_slice(&r[..w]);
        let mut outputs = vec![VirtualClaim {
            poly: self.source.id,
            point,
            value: p.terminal[0],
        }];
        if let Operation::Gated(c) = &self.operation {
            outputs.push(c.claim(&r[w..], p.terminal[1]));
        }
        Ok(ReductionReceipt {
            spec: CheckedSpec::Projection(self.clone()),
            input: input.clone(),
            outputs,
        })
    }
    pub fn encode(&self, p: &ProjectionProof) -> Result<Vec<u8>, ConsumerError> {
        self.check_proof(p)?;
        Ok(p.rounds
            .iter()
            .flatten()
            .chain(&p.terminal)
            .flat_map(|v| v.canonical_bytes())
            .collect())
    }
    pub fn decode(&self, bytes: &[u8]) -> Result<ProjectionProof, ConsumerError> {
        if bytes.len() != self.proof_bytes() {
            return Err(ConsumerError::Shape);
        }
        let mut values = bytes
            .chunks_exact(32)
            .map(|b| F256::from_canonical_bytes(b.try_into().unwrap()));
        let rounds = (0..self.num_rounds())
            .map(|i| values.by_ref().take(self.degree(i) + 1).collect())
            .collect();
        Ok(ProjectionProof {
            rounds,
            terminal: values.collect(),
        })
    }
}
```
