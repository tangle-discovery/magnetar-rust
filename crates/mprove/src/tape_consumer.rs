//! Private, conditional Tape128 virtual consumer. Not wired into C3.
//!
//! The incoming point and every returned source point use the PCS stage order
//! [component-column coordinates, cycle coordinates]. Source commitments must
//! precede these challenges. A successful reduction is NOT authentication: its
//! exact source requests, CPU/flag/state premises and the full register11 a1
//! third-read edge must be discharged by the root's common proof machinery.
//! In particular, opening EC_A1 as an ALU bit does not prove its register origin.
//!
//! Tape contraction: logT degree-3 rounds. Semantic checks: logT degree-7
//! rounds, one independent F256 mixing coefficient per equation and an
//! independent cycle equality point. Conditional error is at most
//! (11*logT + 1)/2^256 per call, before source authentication, the existing
//! nine tape arguments/scan, batching, PCS and Fiat--Shamir composition.

use marith::cols::Cols;
use marith::layout::{flags_bits, Layout, SegId};
use marith::visa::{alu_bits as ab, ecall_kind};
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mspartan::WitnessBits;
use msumcheck::{BitTab, CFactor, ChallengeSource, SumcheckVerifier};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[path = "tape_consumer/codec.rs"]
mod codec;
#[path = "tape_consumer/producer.rs"]
pub mod producer;
#[path = "tape_consumer/relations.rs"]
mod relations;

pub type ComponentClaim = (u32, Vec<F256>, F256);

/// Explicit bridge for the OTHER incoming producer: Virtual Spartan uses
/// [cycle,column], while PCS stage requests and this module use [column,cycle].
pub fn from_vs_claim(log_t: u32, claim: &mpoly::VirtualClaim) -> Result<ComponentClaim, String> {
    if log_t > 24
        || claim.poly != mpoly::PolyId::Segment(SegId::Tape.code())
        || claim.point.len() != log_t as usize + 7
    {
        return Err("VS incoming claim is not the full Tape128 polynomial".into());
    }
    let mut point = claim.point[log_t as usize..].to_vec();
    point.extend_from_slice(&claim.point[..log_t as usize]);
    Ok((SegId::Tape.code(), point, claim.value))
}

/// Exact subcube identity. Different pieces of an unpinned segment cannot alias.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SourceKey {
    pub component: u32,
    pub absolute_start: u64,
    pub column_vars: u32,
}

/// A statement about an EARLIER commitment; this is not an authentication token.
/// With the current common Mosaic commitment all entries carry the same root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceRoot {
    pub key: SourceKey,
    pub root: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceClaim {
    pub source: SourceRoot,
    pub point: Vec<F256>,
    pub value: F256,
}

#[derive(Clone, Debug)]
pub struct Statement<'a> {
    pub a_rom: u32,
    pub log_t: u32,
    pub input: &'a [u8; 32],
    pub output: &'a [u8],
    pub incoming: &'a ComponentClaim,
    /// Verifier-selected, canonical complete list from required_sources().
    pub sources: &'a [SourceRoot],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CycleProof {
    pub rounds: Vec<Vec<F256>>,
    /// Unique absolute source columns in verifier-derived ascending order.
    pub evaluations: Vec<F256>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TapeConsumerProof {
    pub tape: CycleProof,
    pub semantics: CycleProof,
}

/// These are required proof premises, never a list that an equality registry
/// may certify. Existing C3 tape/scan/CPU proofs own the corresponding checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequiredPremise {
    CommonSourceOpenings,
    CpuFlagDecodeAndRegisterOperands,
    Full64EcallA1Register11ThirdRead,
    StateTransitionAndContinuity,
    NineTapeArgumentsAndOffsetScan,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionalReduction {
    consumed: ComponentClaim,
    pub claims: Vec<SourceClaim>,
    pub premises: Vec<RequiredPremise>,
    pub conditional_error_numerator: u64,
    pub denominator_bits: u32,
}

impl ConditionalReduction {
    pub fn consumed(&self) -> &ComponentClaim {
        &self.consumed
    }

    /// Exact Mosaic index seam, including repeated equal-size subcubes of a
    /// segment. The legacy (code,point length) interface cannot identify them.
    /// This conversion performs no authentication and changes no coordinates.
    pub fn indexed_claims(
        &self,
        a_rom: u32,
        log_t: u32,
    ) -> Result<Vec<(usize, Vec<F256>, F256)>, String> {
        let layout = validate_shape(a_rom, log_t)?;
        let subcubes = layout.seg_subcubes();
        self.claims
            .iter()
            .map(|c| {
                if c.point.len() != c.source.key.column_vars as usize + log_t as usize {
                    return Err("source request point dimension".into());
                }
                let i = subcubes
                    .iter()
                    .position(|sc| {
                        sc.id.map(|id| id.code()) == Some(c.source.key.component)
                            && sc.start == c.source.key.absolute_start
                            && sc.log_len == c.source.key.column_vars
                    })
                    .ok_or("source request exact subcube identity")?;
                Ok((i, c.point.clone(), c.value))
            })
            .collect()
    }

    /// Fail closed on the current PCS stage adapter's ambiguous first-match
    /// mapping. Root must integrate the exact indexed seam above for ALU.
    pub fn legacy_component_claims(
        &self,
        a_rom: u32,
        log_t: u32,
    ) -> Result<Vec<ComponentClaim>, String> {
        let layout = validate_shape(a_rom, log_t)?;
        for c in &self.claims {
            if layout
                .seg_subcubes()
                .iter()
                .filter(|sc| {
                    sc.id.map(|id| id.code()) == Some(c.source.key.component)
                        && sc.log_len == c.source.key.column_vars
                })
                .count()
                != 1
            {
                return Err("legacy PCS (code,point length) aliases source subcubes; exact component index required".into());
            }
        }
        Ok(self
            .claims
            .iter()
            .map(|c| (c.source.key.component, c.point.clone(), c.value))
            .collect())
    }

    /// There is deliberately no production success path before root supplies
    /// and tests the third read and all other source consumers.
    pub fn require_production_authentication(&self) -> Result<(), String> {
        Err("Tape consumer is conditional: authenticate exact source openings, CPU/register/state consumers, nine tape arguments/scan and full64 ECALL a1 register11 third read".into())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Atom {
    column: u32,
    complement: bool,
}

impl Atom {
    fn bit(column: u32) -> Self {
        Self {
            column,
            complement: false,
        }
    }
    fn not(column: u32) -> Self {
        Self {
            column,
            complement: true,
        }
    }
    fn at(self, value: F256) -> F256 {
        if self.complement {
            F256::ONE.add(value)
        } else {
            value
        }
    }
}

#[derive(Clone)]
struct Term {
    coefficient: F256,
    atoms: Vec<Atom>,
}

#[derive(Clone)]
struct Relation {
    row: Vec<F256>,
    terms: Vec<Term>,
}

impl Relation {
    fn columns(&self) -> Vec<u32> {
        self.terms
            .iter()
            .flat_map(|t| t.atoms.iter().map(|a| a.column))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
    fn degree(&self) -> usize {
        1 + self.terms.iter().map(|t| t.atoms.len()).max().unwrap_or(0)
    }
    fn final_value(&self, point: &[F256], evaluations: &[F256]) -> Result<F256, String> {
        let columns = self.columns();
        if evaluations.len() != columns.len() {
            return Err("source evaluation count".into());
        }
        let values: BTreeMap<_, _> = columns
            .into_iter()
            .zip(evaluations.iter().copied())
            .collect();
        let mut sum = F256::ZERO;
        for term in &self.terms {
            let product = term
                .atoms
                .iter()
                .fold(term.coefficient, |v, a| v.mul(a.at(values[&a.column])));
            sum = sum.add(product);
        }
        Ok(sum.mul(eq_points(&self.row, point)))
    }
}

fn eq_points(a: &[F256], b: &[F256]) -> F256 {
    a.iter().zip(b).fold(F256::ONE, |v, (&x, &y)| {
        v.mul(F256::ONE.add(x).mul(F256::ONE.add(y)).add(x.mul(y)))
    })
}

fn validate_shape(a_rom: u32, log_t: u32) -> Result<Layout, String> {
    if !(1..=30).contains(&a_rom) || log_t > 24 {
        return Err("Tape consumer shape outside canonical CPU envelope".into());
    }
    Ok(Layout::new(a_rom, 30, log_t))
}

fn source_key(layout: &Layout, absolute: u32) -> Result<SourceKey, String> {
    let sc = layout
        .seg_subcubes()
        .into_iter()
        .find(|sc| {
            absolute as u64 >= sc.start && (absolute as u64) < sc.start + (1u64 << sc.log_len)
        })
        .ok_or("source column outside CPU layout")?;
    let id = sc.id.ok_or("source column is padding")?;
    if id == SegId::Tape {
        return Err("Tape consumer circular source dependency".into());
    }
    Ok(SourceKey {
        component: id.code(),
        absolute_start: sc.start,
        column_vars: sc.log_len,
    })
}

/// Canonical source identities, derived independently of proof values/challenges.
pub fn required_sources(a_rom: u32, log_t: u32) -> Result<Vec<SourceKey>, String> {
    let layout = validate_shape(a_rom, log_t)?;
    let c = Cols::new(layout.clone());
    let (tape, semantics) = relations::templates(&c, &[0; 32]);
    tape.into_iter()
        .chain(semantics)
        .flat_map(|t| t.atoms.into_iter().map(|a| a.column))
        .map(|col| source_key(&layout, col))
        .collect::<Result<BTreeSet<_>, _>>()
        .map(|v| v.into_iter().collect())
}

fn initialize(statement: &Statement<'_>, ts: &mut Transcript) -> Result<Layout, String> {
    let layout = validate_shape(statement.a_rom, statement.log_t)?;
    let expected = required_sources(statement.a_rom, statement.log_t)?;
    if statement.sources.len() != expected.len()
        || statement
            .sources
            .iter()
            .zip(&expected)
            .any(|(r, k)| r.key != *k)
    {
        return Err("missing, duplicated, reordered or incorrect source roots".into());
    }
    if statement.output.len() > (1 << 20)
        || statement.output.len() > (1usize << statement.log_t) * 8
    {
        return Err("public output outside Tape capacity".into());
    }
    if statement.incoming.0 != SegId::Tape.code()
        || statement.incoming.1.len() != statement.log_t as usize + 7
    {
        return Err("incoming claim must identify full Tape128 component and point".into());
    }
    ts.absorb_bytes(dom::TWIST, b"Magnetar/Tape128Consumer/conditional-v1");
    ts.absorb_u32(dom::TWIST, statement.a_rom);
    ts.absorb_u32(dom::TWIST, statement.log_t);
    ts.absorb_bytes(dom::TWIST, statement.input);
    ts.absorb_bytes(dom::TWIST, statement.output);
    ts.absorb_u32(dom::TWIST, statement.sources.len() as u32);
    for source in statement.sources {
        ts.absorb_u32(dom::TWIST, source.key.component);
        ts.absorb_bytes(dom::TWIST, &source.key.absolute_start.to_le_bytes());
        ts.absorb_u32(dom::TWIST, source.key.column_vars);
        ts.absorb_bytes(dom::TWIST, &source.root);
    }
    ts.absorb_u32(dom::TWIST, statement.incoming.0);
    for &r in &statement.incoming.1 {
        ts.absorb_field256(dom::TWIST, r);
    }
    ts.absorb_field256(dom::TWIST, statement.incoming.2);
    Ok(layout)
}

struct Recording<'a> {
    ts: &'a mut Transcript,
    point: Vec<F256>,
}
impl ChallengeSource for Recording<'_> {
    fn absorb_bytes(&mut self, d: u32, b: &[u8]) {
        self.ts.absorb_bytes(d, b);
    }
    fn challenge_field(&mut self, _: u32) -> K {
        panic!("Tape consumer requires full F256 challenges")
    }
    fn challenge_field256(&mut self, d: u32) -> F256 {
        let r = self.ts.challenge_field256(d);
        self.point.push(r);
        r
    }
}

fn absorb_evaluations(ts: &mut Transcript, relation: &Relation, evaluations: &[F256], label: u64) {
    msumcheck::absorb_frame(
        ts,
        dom::TWIST,
        b"Tape128-source-finals-v1",
        &[label, relation.row.len() as u64, relation.degree() as u64],
        0,
        evaluations,
    );
}

fn emit_claims(
    layout: &Layout,
    sources: &[SourceRoot],
    relation: &Relation,
    point: &[F256],
    evaluations: &[F256],
) -> Result<Vec<SourceClaim>, String> {
    relation
        .columns()
        .into_iter()
        .zip(evaluations.iter().copied())
        .map(|(column, value)| {
            let key = source_key(layout, column)?;
            let source = sources
                .iter()
                .find(|s| s.key == key)
                .ok_or("source root omitted")?
                .clone();
            let offset = column as u64 - key.absolute_start;
            let mut p: Vec<_> = (0..key.column_vars)
                .map(|i| {
                    if (offset >> i) & 1 == 0 {
                        F256::ZERO
                    } else {
                        F256::ONE
                    }
                })
                .collect();
            p.extend_from_slice(point);
            Ok(SourceClaim {
                source,
                point: p,
                value,
            })
        })
        .collect()
}

fn prove_relation(
    relation: &Relation,
    expected: F256,
    witness: &WitnessBits,
    ts: &mut Transcript,
    label: u64,
) -> Result<(CycleProof, Vec<F256>), String> {
    let n = relation.row.len();
    if witness.rows() != 1usize << n {
        return Err("source witness cycle count".into());
    }
    let positions: Vec<_> = (0..n).collect();
    let atoms: BTreeSet<_> = relation
        .terms
        .iter()
        .flat_map(|t| t.atoms.iter().copied())
        .collect();
    let mut tables = BTreeMap::new();
    for atom in atoms {
        if atom.column as usize >= witness.w_vars() {
            return Err("source witness column count".into());
        }
        let mut table = BitTab::zeroed(witness.rows());
        for u in 0..witness.rows() {
            if (witness.bit(u, atom.column as usize) != 0) ^ atom.complement {
                table.set_bit(u);
            }
        }
        tables.insert(atom, Arc::new(table));
    }
    // Only logT cycle variables: never allocate a T times selector-suffix cube.
    let mut products = Vec::new();
    let mut drivers = Vec::new();
    for term in &relation.terms {
        let mut p = vec![
            CFactor::eq256(relation.row.clone(), positions.clone()),
            CFactor::Const {
                v: term.coefficient,
            },
        ];
        for atom in &term.atoms {
            p.push(CFactor::tab8p(tables[atom].clone(), positions.clone()));
        }
        // Hints are exact source-factor supports, not a trusted event list.
        let driver = term.atoms.iter().min_by_key(|a| {
            tables[a]
                .words
                .iter()
                .map(|w| w.count_ones() as usize)
                .sum::<usize>()
        });
        drivers.push(driver.map(|a| CFactor::tab8p(tables[a].clone(), positions.clone())));
        products.push(p);
    }
    let mut bridge = Recording {
        ts,
        point: Vec::new(),
    };
    let (rounds, finals) = msumcheck::prove_compact_hinted(
        products,
        &drivers,
        n,
        &mut bridge,
        dom::TWIST,
        msumcheck::engine_threads(),
    )
    .map_err(|e| e.to_string())?;
    let point = bridge.point;
    let mut values = BTreeMap::new();
    for (term, final_values) in relation.terms.iter().zip(finals) {
        for (atom, v) in term.atoms.iter().zip(final_values.into_iter().skip(2)) {
            let value = atom.at(v); // complement is its own inverse in characteristic two
            if values
                .insert(atom.column, value)
                .is_some_and(|old| old != value)
            {
                return Err("inconsistent source factor finals".into());
            }
        }
    }
    let evaluations: Vec<_> = relation.columns().iter().map(|c| values[c]).collect();
    let mut check = SumcheckVerifier::new(expected, n);
    for (coeff, &r) in rounds.iter().zip(&point) {
        check
            .verify_sum(coeff, relation.degree())
            .map_err(|e| e.to_string())?;
        check.fold(coeff, r);
    }
    check
        .final_check(relation.final_value(&point, &evaluations)?)
        .map_err(|e| e.to_string())?;
    absorb_evaluations(ts, relation, &evaluations, label);
    Ok((
        CycleProof {
            rounds,
            evaluations,
        },
        point,
    ))
}

fn verify_relation(
    relation: &Relation,
    expected: F256,
    proof: &CycleProof,
    ts: &mut Transcript,
    label: u64,
) -> Result<Vec<F256>, String> {
    let n = relation.row.len();
    if proof.rounds.len() != n || proof.evaluations.len() != relation.columns().len() {
        return Err("Tape consumer proof/source shape".into());
    }
    let degree = relation.degree();
    let mut check = SumcheckVerifier::new(expected, n);
    let mut point = Vec::with_capacity(n);
    for (round, coeff) in proof.rounds.iter().enumerate() {
        if coeff.len() != degree + 1 {
            return Err("Tape consumer exact round degree".into());
        }
        check.verify_sum(coeff, degree).map_err(|e| e.to_string())?;
        msumcheck::absorb_round(ts, dom::TWIST, n, round, degree, coeff);
        let r = ts.challenge_field256(dom::TWIST);
        check.fold(coeff, r);
        point.push(r);
    }
    check
        .final_check(relation.final_value(&point, &proof.evaluations)?)
        .map_err(|e| e.to_string())?;
    absorb_evaluations(ts, relation, &proof.evaluations, label);
    Ok(point)
}

fn finish(
    layout: &Layout,
    sources: &[SourceRoot],
    incoming: &ComponentClaim,
    a: (&Relation, &[F256], &[F256]),
    b: (&Relation, &[F256], &[F256]),
) -> Result<ConditionalReduction, String> {
    let mut claims = emit_claims(layout, sources, a.0, a.1, a.2)?;
    claims.extend(emit_claims(layout, sources, b.0, b.1, b.2)?);
    Ok(ConditionalReduction {
        consumed: incoming.clone(),
        claims,
        premises: vec![
            RequiredPremise::CommonSourceOpenings,
            RequiredPremise::CpuFlagDecodeAndRegisterOperands,
            RequiredPremise::Full64EcallA1Register11ThirdRead,
            RequiredPremise::StateTransitionAndContinuity,
            RequiredPremise::NineTapeArgumentsAndOffsetScan,
        ],
        conditional_error_numerator: 11 * layout.log_t as u64 + 1,
        denominator_bits: 256,
    })
}

pub fn prove(
    statement: &Statement<'_>,
    witness: &WitnessBits,
    ts: &mut Transcript,
) -> Result<(TapeConsumerProof, ConditionalReduction), String> {
    let layout = initialize(statement, ts)?;
    let c = Cols::new(layout.clone());
    let tape = relations::tape(&c, &statement.incoming.1);
    let (a, pa) = prove_relation(&tape, statement.incoming.2, witness, ts, 0)?;
    let semantics = relations::semantics(&c, statement.input, ts);
    let (b, pb) = prove_relation(&semantics, F256::ZERO, witness, ts, 1)?;
    let residual = finish(
        &layout,
        statement.sources,
        statement.incoming,
        (&tape, &pa, &a.evaluations),
        (&semantics, &pb, &b.evaluations),
    )?;
    Ok((
        TapeConsumerProof {
            tape: a,
            semantics: b,
        },
        residual,
    ))
}

/// Verifier needs only shape, public bytes, earlier source roots and proof.
/// No ELF, CPU records, host events, output replay or witness is accepted here.
pub fn verify(
    statement: &Statement<'_>,
    proof: &TapeConsumerProof,
    ts: &mut Transcript,
) -> Result<ConditionalReduction, String> {
    let layout = initialize(statement, ts)?;
    let c = Cols::new(layout.clone());
    let tape = relations::tape(&c, &statement.incoming.1);
    let pa = verify_relation(&tape, statement.incoming.2, &proof.tape, ts, 0)?;
    let semantics = relations::semantics(&c, statement.input, ts);
    let pb = verify_relation(&semantics, F256::ZERO, &proof.semantics, ts, 1)?;
    finish(
        &layout,
        statement.sources,
        statement.incoming,
        (&tape, &pa, &proof.tape.evaluations),
        (&semantics, &pb, &proof.semantics.evaluations),
    )
}
