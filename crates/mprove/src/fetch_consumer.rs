//! Conditional Fetch reduction, deliberately separate from production C3.
//!
//! For Boolean Pc columns p_i(u), the complete allocated Fetch polynomial is
//! F(r,s) = sum_{u,m,b} eq(r,u) eq(s,b) ROM(m,b)
//!                         product_i (1 + m_i + p_i(u)).
//! The ROM has the original column-major bit layout, including zero padding.
//! We use the existing compact sumcheck, field and transcript primitives.
//! No Fetch commitment, event list, program access or old Shout endpoint is
//! used. Every final Pc/ROM evaluation remains an explicit parent obligation.
//! This module does NOT register a production consumer or establish coverage.

use marith::layout::{Layout, SegId};
use mfield::tower256::F256;
use mhash::{dom, Transcript};
use mpoly::{PolyId, VirtualClaim};
use mspartan::Segment;
use msumcheck::{BitTab, CFactor, ChallengeSource, SumcheckVerifier};
use std::sync::Arc;

use crate::wire::Vk;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchError {
    Shape,
    InputIdentity,
    MissingParent(usize),
    ParentIdentity(usize),
    ParentRejected(usize),
    Sumcheck(msumcheck::SumcheckError),
}

#[cfg(test)]
#[path = "fetch_consumer/reference_tests.rs"]
mod reference_tests;
impl From<msumcheck::SumcheckError> for FetchError {
    fn from(e: msumcheck::SumcheckError) -> Self {
        Self::Sumcheck(e)
    }
}

/// Exact canonical table identity. Root's static-table adapter must check
/// every field against the ORIGINAL VK and its maintained table interface.
/// It must not authenticate this by recomputing a program or trusting a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RomIdentity {
    pub root: [u8; 32],
    pub address_vars: usize,
    pub column_vars: usize,
    pub logical_columns: usize,
    pub physical_vars: usize,
    pub packing_vars: usize,
    pub basis: mpcs::rs::PcsBasis,
}
// Fixed protocol properties (not proof-controlled): packing = 128 consecutive
// bits per K; original subspace-Lagrange PCS basis; index m + (b << a_rom);
// physical floor 2^13 bits, unused physical high coordinates fixed to zero.

#[derive(Clone, Debug)]
pub enum FetchParent {
    Pc {
        cube: Segment,
        claim: VirtualClaim,
    },
    Rom {
        table: RomIdentity,
        point: Vec<F256>,
        value: F256,
    },
}
impl FetchParent {
    pub fn same_identity_and_value(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Pc { cube: a, claim: x }, Self::Pc { cube: b, claim: y }) => {
                a == b && x.poly == y.poly && x.point == y.point && x.value == y.value
            }
            (
                Self::Rom {
                    table: a,
                    point: x,
                    value: v,
                },
                Self::Rom {
                    table: b,
                    point: y,
                    value: w,
                },
            ) => a == b && x == y && v == w,
            _ => false,
        }
    }
}

/// An orchestrator implementation must run the real computing Pc consumer
/// recursively and the existing authenticated static-ROM route. Returning an
/// endpoint by label, point length, or host execution is not authentication.
pub trait FetchParentVerifier {
    fn verify_parent(&mut self, required: &FetchParent) -> Result<FetchParent, FetchError>;
}

#[derive(Clone, Debug)]
pub struct FetchSpec {
    log_cycles: usize,
    pc: Segment,
    fetch: Segment,
    rom: RomIdentity,
}
#[derive(Clone, Debug)]
pub struct FetchProof {
    pub boolean_rounds: Vec<Vec<F256>>,
    pub boolean_pc: F256,
    pub lookup_rounds: Vec<Vec<F256>>,
    pub pc_values: Vec<F256>,
    pub rom_value: F256,
}

/// A checked algebraic reduction, pending authentication of ALL parents.
/// Only verify() constructs it. This is intentionally not a coverage receipt.
#[derive(Clone, Debug)]
pub struct PendingFetch {
    input: VirtualClaim,
    parents: Vec<FetchParent>,
}
pub struct AuthenticatedFetch {
    input: VirtualClaim,
    parents: Vec<FetchParent>,
}
impl PendingFetch {
    pub fn input(&self) -> &VirtualClaim {
        &self.input
    }
    pub fn parents(&self) -> &[FetchParent] {
        &self.parents
    }
    pub fn authenticate<V: FetchParentVerifier>(
        self,
        verifier: &mut V,
    ) -> Result<AuthenticatedFetch, FetchError> {
        for (i, parent) in self.parents.iter().enumerate() {
            let checked = verifier.verify_parent(parent)?;
            if !parent.same_identity_and_value(&checked) {
                return Err(FetchError::ParentIdentity(i));
            }
        }
        Ok(AuthenticatedFetch {
            input: self.input,
            parents: self.parents,
        })
    }
}
impl AuthenticatedFetch {
    pub fn input(&self) -> &VirtualClaim {
        &self.input
    }
    pub fn parents(&self) -> &[FetchParent] {
        &self.parents
    }
}

struct Recording<'a> {
    ts: &'a mut Transcript,
    point: Vec<F256>,
}
impl ChallengeSource for Recording<'_> {
    fn absorb_bytes(&mut self, d: u32, b: &[u8]) {
        self.ts.absorb_bytes(d, b);
    }
    fn challenge_field(&mut self, d: u32) -> mfield::K {
        self.ts.challenge_field(d)
    }
    fn challenge_field256(&mut self, d: u32) -> F256 {
        let x = self.ts.challenge_field256(d);
        self.point.push(x);
        x
    }
}

impl FetchSpec {
    /// The VK and cycle count must come from the verifier statement, not proof
    /// bytes. A missing/incorrect original root is never replaced by a label.
    pub fn new(vk: &Vk, log_cycles: usize) -> Result<Self, FetchError> {
        let a = vk.log_rows_rom as usize;
        if !(1..=30).contains(&a)
            || log_cycles > 24
            || vk.flags & 1 == 0
            || vk.cols_rom as usize != mvm::rom::RomRow::width_bits(a as u32)
            || vk.cm_rom == [0; 32]
        {
            return Err(FetchError::Shape);
        }
        let layout = Layout::new(a as u32, 30, log_cycles as u32);
        let cube = |id| {
            let log_len = layout.alloc_width(id).trailing_zeros() as usize;
            Segment {
                id: PolyId::Segment(id.code()),
                log_len,
                suffix: layout.col_base(id) >> log_len,
                padding: false,
            }
        };
        let fetch = cube(SegId::Fetch);
        Ok(Self {
            log_cycles,
            pc: cube(SegId::Pc),
            fetch,
            rom: RomIdentity {
                root: vk.cm_rom,
                address_vars: a,
                column_vars: fetch.log_len,
                logical_columns: vk.cols_rom as usize,
                physical_vars: (a + fetch.log_len).max(13),
                packing_vars: mpcs::ringswitch::PACK_VARS,
                basis: mpcs::rs::PcsBasis::Lagrange,
            },
        })
    }
    pub fn pc_cube(&self) -> Segment {
        self.pc
    }
    pub fn fetch_cube(&self) -> Segment {
        self.fetch
    }
    pub fn rom_identity(&self) -> &RomIdentity {
        &self.rom
    }
    pub fn log_cycles(&self) -> usize {
        self.log_cycles
    }
    pub fn lookup_degrees(&self) -> Vec<usize> {
        let mut d = vec![2; self.rom.address_vars];
        d.extend(vec![self.rom.address_vars + 1; self.log_cycles]);
        d.extend(vec![2; self.fetch.log_len]);
        d
    }
    /// Conservative local algebraic union bound numerator over |F256|:
    /// Booleanity random weighting + degree-three sumcheck, then lookup SC.
    /// Excludes all recursive Pc consumers, static-table PCS, batching and FS.
    pub fn local_error_numerator(&self) -> usize {
        4 * (self.log_cycles + self.pc.log_len) + self.lookup_degrees().iter().sum::<usize>()
    }
    pub fn proof_bytes(&self) -> usize {
        32 * (4 * (self.log_cycles + self.pc.log_len)
            + 1
            + self.lookup_degrees().iter().map(|d| d + 1).sum::<usize>()
            + self.rom.address_vars
            + 1)
    }
    /// Fixed, verifier-shaped payload: no proof-controlled allocation counts.
    /// Every coordinate/coefficient/terminal uses all 32 canonical bytes.
    pub fn encode(&self, proof: &FetchProof) -> Result<Vec<u8>, FetchError> {
        if proof.boolean_rounds.len() != self.log_cycles + self.pc.log_len
            || proof.boolean_rounds.iter().any(|r| r.len() != 4)
            || proof.lookup_rounds.len() != self.lookup_degrees().len()
            || proof
                .lookup_rounds
                .iter()
                .zip(self.lookup_degrees())
                .any(|(r, d)| r.len() != d + 1)
            || proof.pc_values.len() != self.rom.address_vars
        {
            return Err(FetchError::Shape);
        }
        let values = proof
            .boolean_rounds
            .iter()
            .flatten()
            .chain(std::iter::once(&proof.boolean_pc))
            .chain(proof.lookup_rounds.iter().flatten())
            .chain(proof.pc_values.iter())
            .chain(std::iter::once(&proof.rom_value));
        let mut bytes = Vec::with_capacity(self.proof_bytes());
        for v in values {
            bytes.extend_from_slice(&v.canonical_bytes());
        }
        Ok(bytes)
    }
    pub fn decode(&self, bytes: &[u8]) -> Result<FetchProof, FetchError> {
        if bytes.len() != self.proof_bytes() {
            return Err(FetchError::Shape);
        }
        let mut values = bytes
            .chunks_exact(32)
            .map(|b| F256::from_canonical_bytes(b.try_into().unwrap()));
        let boolean_rounds = (0..self.log_cycles + self.pc.log_len)
            .map(|_| values.by_ref().take(4).collect())
            .collect();
        let boolean_pc = values.next().unwrap();
        let lookup_rounds = self
            .lookup_degrees()
            .into_iter()
            .map(|d| values.by_ref().take(d + 1).collect())
            .collect();
        let pc_values = values.by_ref().take(self.rom.address_vars).collect();
        let rom_value = values.next().unwrap();
        Ok(FetchProof {
            boolean_rounds,
            boolean_pc,
            lookup_rounds,
            pc_values,
            rom_value,
        })
    }
    fn check_input(&self, input: &VirtualClaim) -> Result<(), FetchError> {
        if input.poly != self.fetch.id || input.point.len() != self.log_cycles + self.fetch.log_len
        {
            return Err(FetchError::InputIdentity);
        }
        Ok(())
    }
    fn bind(&self, input: &VirtualClaim, ts: &mut Transcript) {
        ts.absorb_bytes(dom::SHOUT, &self.rom.root);
        let mut v = input.point.clone();
        v.push(input.value);
        msumcheck::absorb_frame(
            ts,
            dom::SHOUT,
            b"virtual-fetch-input-v1",
            &[
                self.log_cycles as u64,
                self.pc.log_len as u64,
                self.pc.suffix,
                self.fetch.log_len as u64,
                self.fetch.suffix,
                self.rom.address_vars as u64,
                self.rom.logical_columns as u64,
                self.rom.physical_vars as u64,
                SegId::Pc.code() as u64,
                SegId::Fetch.code() as u64,
                128,
                1, // canonical original ROM subspace-Lagrange basis
            ],
            0,
            &v,
        );
    }
    fn terminal(&self, ts: &mut Transcript, which: u64, values: &[F256]) {
        msumcheck::absorb_frame(
            ts,
            dom::SHOUT,
            b"virtual-fetch-terminals-v1",
            &[self.log_cycles as u64, self.rom.address_vars as u64, which],
            0,
            values,
        );
    }
    fn pc_parent(&self, u: &[F256], c: &[F256], value: F256) -> FetchParent {
        let mut point = u.to_vec();
        point.extend_from_slice(c);
        FetchParent::Pc {
            cube: self.pc,
            claim: VirtualClaim {
                poly: self.pc.id,
                point,
                value,
            },
        }
    }
    /// Sources are the original allocated Pc bits, index c + (u << lp), and
    /// the original canonical ROM table, index m + (b << a), including floor.
    /// There is no incoming Fetch source. Packed selectors cost O(T*a) bits;
    /// no T*allocated-Fetch field table or T*ROM-address table is constructed.
    pub fn prove(
        &self,
        input: &VirtualClaim,
        pc: Arc<BitTab>,
        rom: Arc<BitTab>,
        ts: &mut Transcript,
    ) -> Result<FetchProof, FetchError> {
        self.check_input(input)?;
        let (n, a, lp, lw) = (
            self.log_cycles,
            self.rom.address_vars,
            self.pc.log_len,
            self.fetch.log_len,
        );
        if pc.bits != 1usize << (n + lp) || rom.bits != 1usize << self.rom.physical_vars {
            return Err(FetchError::Shape);
        }
        self.bind(input, ts);
        let tau: Vec<_> = (0..n + lp)
            .map(|_| ts.challenge_field256(dom::SHOUT))
            .collect();
        let p = CFactor::tab8p(pc.clone(), (0..n + lp).collect());
        let e = CFactor::eq256(tau, (0..n + lp).collect());
        let (boolean_rounds, finals) = msumcheck::prove_compact(
            vec![vec![e.clone(), p.clone(), p.clone()], vec![e, p]],
            n + lp,
            ts,
            dom::SHOUT,
            msumcheck::engine_threads(),
        )?;
        let boolean_pc = finals[0][1];
        self.terminal(ts, 0, &[boolean_pc]);

        // Sumcheck order [address, cycle, column]. Q_i(m_i,u) is a packed
        // Boolean table with exactly T nonzero entries, not a trusted list.
        let mut factors = vec![
            CFactor::eq256(input.point[..n].to_vec(), (a..a + n).collect()),
            CFactor::eq256(input.point[n..].to_vec(), (a + n..a + n + lw).collect()),
        ];
        for i in 0..a {
            let mut q = BitTab::zeroed(2usize << n);
            for u in 0..1usize << n {
                q.set_bit(2 * u + pc.bit(i + (u << lp)) as usize);
            }
            let pos = std::iter::once(i).chain(a..a + n).collect();
            factors.push(CFactor::tab8p(Arc::new(q), pos));
        }
        let logical = if self.rom.physical_vars == a + lw {
            rom
        } else {
            let mut t = BitTab::zeroed(1usize << (a + lw));
            for i in 0..t.bits {
                if rom.bit(i) {
                    t.set_bit(i);
                }
            }
            Arc::new(t)
        };
        factors.push(CFactor::tab8p(
            logical,
            (0..a).chain(a + n..a + n + lw).collect(),
        ));
        let mut rec = Recording { ts, point: vec![] };
        let (lookup_rounds, finals) = msumcheck::prove_compact(
            vec![factors],
            a + n + lw,
            &mut rec,
            dom::SHOUT,
            msumcheck::engine_threads(),
        )?;
        let pc_values: Vec<_> = (0..a)
            .map(|i| finals[0][2 + i] + F256::ONE + rec.point[i])
            .collect();
        let rom_value = finals[0][2 + a];
        let mut values = pc_values.clone();
        values.push(rom_value);
        self.terminal(rec.ts, 1, &values);
        Ok(FetchProof {
            boolean_rounds,
            boolean_pc,
            lookup_rounds,
            pc_values,
            rom_value,
        })
    }
    /// Reads only VK-derived shape, incoming exact F256 claim and proof.
    /// Work and allocations are O(a + log T + allocated column width), with
    /// no program/trace/table reconstruction and no evaluation argument here.
    pub fn verify(
        &self,
        input: &VirtualClaim,
        proof: &FetchProof,
        ts: &mut Transcript,
    ) -> Result<PendingFetch, FetchError> {
        self.check_input(input)?;
        let (n, a, lp, lw) = (
            self.log_cycles,
            self.rom.address_vars,
            self.pc.log_len,
            self.fetch.log_len,
        );
        if proof.pc_values.len() != a
            || proof.boolean_rounds.len() != n + lp
            || proof.lookup_rounds.len() != a + n + lw
        {
            return Err(FetchError::Shape);
        }
        self.bind(input, ts);
        let tau: Vec<_> = (0..n + lp)
            .map(|_| ts.challenge_field256(dom::SHOUT))
            .collect();
        let mut b = SumcheckVerifier::new(F256::ZERO, n + lp);
        for p in &proof.boolean_rounds {
            b.round_with(ts, dom::SHOUT, p, 3)?;
        }
        b.final_check(
            mpoly::eq_points256(&tau, &b.challenges)
                * (proof.boolean_pc.square() + proof.boolean_pc),
        )?;
        let mut parents =
            vec![self.pc_parent(&b.challenges[lp..], &b.challenges[..lp], proof.boolean_pc)];
        self.terminal(ts, 0, &[proof.boolean_pc]);
        let degrees = self.lookup_degrees();
        let mut v = SumcheckVerifier::new(input.value, a + n + lw);
        for (p, &d) in proof.lookup_rounds.iter().zip(&degrees) {
            v.round_with(ts, dom::SHOUT, p, d)?;
        }
        let rho = &v.challenges;
        let mut terminal = mpoly::eq_points256(&input.point[..n], &rho[a..a + n])
            * mpoly::eq_points256(&input.point[n..], &rho[a + n..])
            * proof.rom_value;
        for (i, &p) in proof.pc_values.iter().enumerate() {
            terminal = terminal * (F256::ONE + rho[i] + p);
            let column: Vec<_> = (0..lp)
                .map(|k| {
                    if (i >> k) & 1 == 1 {
                        F256::ONE
                    } else {
                        F256::ZERO
                    }
                })
                .collect();
            parents.push(self.pc_parent(&rho[a..a + n], &column, p));
        }
        v.final_check(terminal)?;
        let mut point = rho[..a].to_vec();
        point.extend_from_slice(&rho[a + n..]);
        point.resize(self.rom.physical_vars, F256::ZERO);
        parents.push(FetchParent::Rom {
            table: self.rom.clone(),
            point,
            value: proof.rom_value,
        });
        let mut values = proof.pc_values.clone();
        values.push(proof.rom_value);
        self.terminal(ts, 1, &values);
        Ok(PendingFetch {
            input: input.clone(),
            parents,
        })
    }
}
