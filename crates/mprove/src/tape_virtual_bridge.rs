//! Full Tape69/alloc128 consumer bridge over the existing, committed Tape source.
//!
//! This module is deliberately not registered in lib.rs or C3. It consumes the
//! native VS order [cycle, column] and produces exact physical-G claims. A
//! PendingTape is a reduction, never acceptance. Authentication also verifies the
//! native Tape producer's claims in the SAME Mosaic/ring/Ligerito argument.
//!
//! Current producer limitation: S1t/D4, valid, and padding still require the
//! committed Tape component. require_virtual_elimination therefore fails closed.
//! This bridge does not establish an uncommitted-Tape construction or 120 bits.

use marith::layout::{tape_bits, Layout, SegId};
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mpcs::{
    evalarg::LigeritoProof,
    mosaic::{BatchOutput, MosaicLayout},
    ringswitch::RingSwitchProof,
};
use mpoly::{PolyId, VirtualClaim};

pub type ComponentClaim = (usize, Vec<F256>, F256);
pub const CHILDREN: usize = 65; // PB8 + four LF5 bits + valid + 59 padding columns.

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Term {
    Bytes,
    Length(usize),
    Valid,
    Padding(usize),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub term: Term,
    pub component: usize,
    pub code: u32,
    pub point: Vec<F256>,
    pub coefficient: F256,
    pub suffix: u64,
    pub suffix_len: usize,
}

#[derive(Clone, Debug)]
pub struct BridgeProof {
    pub values: Vec<F256>,
}

/// Only the verifier constructs this. Every leaf remains unauthenticated.
pub struct PendingTape {
    cm_g: [u8; 32],
    input: VirtualClaim,
    leaves: Vec<ComponentClaim>,
}

impl PendingTape {
    pub fn leaves(&self) -> &[ComponentClaim] {
        &self.leaves
    }
    pub fn input(&self) -> &VirtualClaim {
        &self.input
    }
}

/// Checked native reduction; its complete claim set still needs the common PCS.
pub struct CheckedProducer {
    cm_g: [u8; 32],
    claims: Vec<ComponentClaim>,
}
impl CheckedProducer {
    pub fn claims(&self) -> &[ComponentClaim] {
        &self.claims
    }
}

/// Constructed only after the real common PCS opening verifies.
pub struct AuthenticatedTape {
    input: VirtualClaim,
}
impl AuthenticatedTape {
    pub fn input(&self) -> &VirtualClaim {
        &self.input
    }
}

pub struct TapeBridge {
    n: usize,
    cm_g: [u8; 32],
    layout: MosaicLayout,
    codes: Vec<u32>,
    tape: usize,
    pb8: usize,
    lf5: usize,
}

fn fixed_bits(value: usize, width: usize) -> Vec<F256> {
    (0..width)
        .map(|i| F256::from_k(K(((value >> i) & 1) as u128)))
        .collect()
}

impl TapeBridge {
    /// All indices come from the canonical registry. No prover-selected index,
    /// code/width first-match, Derived label, or freely asserted zero is accepted.
    pub fn new(
        a_rom: u32,
        n: u32,
        extra: &[(u32, usize)],
        layout: &MosaicLayout,
        codes: &[u32],
        cm_g: [u8; 32],
    ) -> Result<Self, String> {
        if a_rom >= 63 || n >= 63 {
            return Err("bridge coordinates exceed native G representation".into());
        }
        if (tape_bits::BYTES, tape_bits::LEN, tape_bits::VALID) != (0, 64, 68) {
            return Err("Tape schema changed: rederive consumer".into());
        }
        let registry = Layout::new(a_rom, 30, n);
        let spec = registry
            .segs
            .iter()
            .find(|s| s.id == SegId::Tape)
            .ok_or("missing Tape")?;
        if spec.width != 69 || spec.alloc != 128 {
            return Err("Tape69/alloc128 required".into());
        }
        let (expected, expected_codes, _) = crate::pcs::mosaic_layout_for(a_rom, n, extra)?;
        // Use the actual PCS admission rule. There is no new log_t<=24
        // restriction or change to the machine's input/retirement ABI.
        let packed = expected.l().checked_sub(7).ok_or("G packing width")?;
        if packed < 6 || packed > mpcs::params::MAX_LOG_LEN as usize {
            return Err("physical G lies outside the existing PCS envelope".into());
        }
        if expected_codes != codes
            || expected.l() != layout.l()
            || expected.n_components() != layout.n_components()
        {
            return Err("physical G registry mismatch".into());
        }
        for i in 0..expected.n_components() {
            if expected.log_len(i) != layout.log_len(i)
                || expected.suffix(i) != layout.suffix(i)
                || expected.suffix_len(i) != layout.suffix_len(i)
                || expected.block_start(i) != layout.block_start(i)
            {
                return Err("physical G subcube mismatch".into());
            }
        }
        // Preserve physical occurrence, including the duplicate Alu code/width
        // case elsewhere in this registry. Never resolve those by first match.
        let unique = |code, width| -> Result<usize, String> {
            let hits: Vec<_> = codes
                .iter()
                .enumerate()
                .filter(|&(i, c)| *c == code && layout.log_len(i) == width)
                .map(|(i, _)| i)
                .collect();
            if hits.len() != 1 {
                return Err(format!(
                    "ambiguous/missing physical component {code}/{width}"
                ));
            }
            Ok(hits[0])
        };
        let tape = unique(SegId::Tape.code(), n as usize + 7)?;
        let pb8 = unique(crate::memstages::AUX_PB8, n as usize + 6)?;
        let lf5 = unique(crate::memstages::AUX_LF5, n as usize + 5)?;
        Ok(Self {
            n: n as usize,
            cm_g,
            layout: expected,
            codes: codes.to_vec(),
            tape,
            pb8,
            lf5,
        })
    }

    /// Native VS claims are [rinst, rcol_local], not physical [column, cycle].
    pub fn requests(&self, input: &VirtualClaim) -> Result<Vec<Request>, String> {
        if input.poly != PolyId::Segment(SegId::Tape.code()) || input.point.len() != self.n + 7 {
            return Err("incoming Tape claim identity/order/width".into());
        }
        let t = &input.point[..self.n];
        let p = &input.point[self.n..];
        let request = |term, component, point, coefficient| Request {
            term,
            component,
            code: self.codes[component],
            point,
            coefficient,
            suffix: self.layout.suffix(component),
            suffix_len: self.layout.suffix_len(component),
        };
        // PB8 source index is u + (col << n): [cycle, b0,b1,b2,j0,j1,j2].
        let mut bp = t.to_vec();
        bp.extend_from_slice(&p[..6]);
        let mut out = vec![request(Term::Bytes, self.pb8, bp, F256::ONE + p[6])];
        for bit in 0..4 {
            // LF5 source index is u + (bit << n), five bit-index coordinates.
            let mut lp = t.to_vec();
            lp.extend(fixed_bits(bit, 5));
            out.push(request(
                Term::Length(bit),
                self.lf5,
                lp,
                p[6] * mpoly::eq_eval256(&p[..6], bit as u64),
            ));
        }
        // No native arbitrary-point valid/padding producer exists. Keep their
        // exact current physical Tape identities; never assume an oracle or a
        // host padding flag. These prevent virtual elimination, explicitly.
        for col in 68..128 {
            let mut cp = fixed_bits(col, 7);
            cp.extend_from_slice(t);
            let term = if col == 68 {
                Term::Valid
            } else {
                Term::Padding(col)
            };
            out.push(request(
                term,
                self.tape,
                cp,
                p[6] * mpoly::eq_eval256(&p[..6], (col - 64) as u64),
            ));
        }
        assert_eq!(out.len(), CHILDREN);
        Ok(out)
    }

    /// Normalize an existing producer's full Tape point [column7, cycle].
    pub fn component_input(
        &self,
        component: usize,
        point: &[F256],
        value: F256,
    ) -> Result<VirtualClaim, String> {
        if component != self.tape || point.len() != self.n + 7 {
            return Err("physical Tape input identity".into());
        }
        let mut vs = point[7..].to_vec();
        vs.extend_from_slice(&point[..7]);
        Ok(VirtualClaim {
            poly: PolyId::Segment(SegId::Tape.code()),
            point: vs,
            value,
        })
    }

    pub fn prove(
        &self,
        input: &VirtualClaim,
        eval: impl Fn(&Request) -> Result<F256, String>,
    ) -> Result<BridgeProof, String> {
        let requests = self.requests(input)?;
        let proof = BridgeProof {
            values: requests.iter().map(eval).collect::<Result<_, _>>()?,
        };
        self.check(input, &proof)?;
        Ok(proof)
    }

    fn check(&self, input: &VirtualClaim, proof: &BridgeProof) -> Result<Vec<Request>, String> {
        let req = self.requests(input)?;
        if proof.values.len() != CHILDREN {
            return Err("missing/extra byte/length/valid/padding term".into());
        }
        let mut reconstructed = F256::ZERO;
        for (r, &v) in req.iter().zip(&proof.values) {
            if matches!(r.term, Term::Padding(_)) && v != F256::ZERO {
                return Err("nonzero Tape padding claim".into());
            }
            reconstructed = reconstructed + r.coefficient * v;
        }
        if reconstructed != input.value {
            return Err("full Tape decomposition mismatch".into());
        }
        Ok(req)
    }

    pub fn verify(
        &self,
        input: &VirtualClaim,
        proof: &BridgeProof,
        ts: &mut Transcript,
    ) -> Result<PendingTape, String> {
        let req = self.check(input, proof)?;
        ts.absorb_bytes(dom::MOSAIC, b"Tape69-alloc128-consumer-bridge-v1");
        ts.absorb_bytes(dom::MOSAIC, &self.cm_g);
        ts.absorb_u32(dom::MOSAIC, self.n as u32);
        for &x in &input.point {
            ts.absorb_field256(dom::MOSAIC, x);
        }
        ts.absorb_field256(dom::MOSAIC, input.value);
        for (r, &v) in req.iter().zip(&proof.values) {
            ts.absorb_u32(dom::MOSAIC, r.component as u32);
            ts.absorb_u32(dom::MOSAIC, r.code);
            ts.absorb_bytes(dom::MOSAIC, &r.suffix.to_le_bytes());
            ts.absorb_u32(dom::MOSAIC, r.suffix_len as u32);
            for &x in &r.point {
                ts.absorb_field256(dom::MOSAIC, x);
            }
            ts.absorb_field256(dom::MOSAIC, v);
        }
        Ok(PendingTape {
            cm_g: self.cm_g,
            input: input.clone(),
            leaves: req
                .into_iter()
                .zip(&proof.values)
                .map(|(r, &v)| (r.component, r.point, v))
                .collect(),
        })
    }

    /// Authenticate the native producer itself, including every S1t/D4 claim.
    pub fn verify_producer(
        &self,
        log_l2: u32,
        output: &[u8],
        proof: &crate::memstages::TapeStageProof,
        ts: &mut Transcript,
    ) -> Result<CheckedProducer, String> {
        let claims = crate::memstages::verify_tape(
            self.n as u32,
            log_l2,
            output.len(),
            SegId::Tape.code(),
            7,
            output,
            proof,
            ts,
        )?;
        let mut physical = Vec::with_capacity(claims.len());
        for (code, point, value) in claims {
            let hits: Vec<_> = self
                .codes
                .iter()
                .enumerate()
                .filter(|&(i, c)| *c == code && self.layout.log_len(i) == point.len())
                .map(|(i, _)| i)
                .collect();
            if hits.len() != 1 {
                return Err("ambiguous native producer physical G identity".into());
            }
            physical.push((hits[0], point, value));
        }
        Ok(CheckedProducer {
            cm_g: self.cm_g,
            claims: physical,
        })
    }

    pub fn common_claims(
        &self,
        pending: &[PendingTape],
        producer: &CheckedProducer,
        companion: &[ComponentClaim],
    ) -> Result<Vec<ComponentClaim>, String> {
        if pending.is_empty()
            || producer.cm_g != self.cm_g
            || pending.iter().any(|p| p.cm_g != self.cm_g)
        {
            return Err("missing claim or different early G commitment".into());
        }
        let mut all = companion.to_vec();
        all.extend_from_slice(&producer.claims);
        for p in pending {
            all.extend_from_slice(&p.leaves);
        }
        Ok(all)
    }

    /// Standalone acceptance requires this real common proof. No host equality
    /// check, callback returning true, or Derived label authenticates a leaf.
    pub fn authenticate(
        &self,
        pending: &[PendingTape],
        producer: &CheckedProducer,
        companion: &[ComponentClaim],
        batch: &BatchOutput,
        rs: &RingSwitchProof,
        lig: &LigeritoProof,
        ts: &mut Transcript,
    ) -> Result<Vec<AuthenticatedTape>, String> {
        let claims = self.common_claims(pending, producer, companion)?;
        absorb_claims(ts, &claims);
        let r_g =
            mpcs::mosaic::verify_batch(ts, &self.layout, &claims, &batch.round_msgs, batch.v_G)?;
        if r_g != batch.r_G {
            return Err("common PCS stored batch point differs from verifier challenges".into());
        }
        let (r, v) = mpcs::ringswitch::check_ringswitch(ts, &r_g, batch.v_G, rs)?;
        let params = mpcs::params::params_for_log_len((self.layout.l() - 7) as u32);
        if !mpcs::evalarg::verify(&params, &self.cm_g, &r, v, lig, ts) {
            return Err("common Ligerito opening rejected".into());
        }
        Ok(pending
            .iter()
            .map(|p| AuthenticatedTape {
                input: p.input.clone(),
            })
            .collect())
    }

    /// The existing producer returns evaluations at its OWN challenges. It
    /// cannot be treated as answering arbitrary incoming-point requests.
    pub fn require_existing_source_points(
        &self,
        input: &VirtualClaim,
        producer: &CheckedProducer,
    ) -> Result<(), String> {
        let missing = self
            .requests(input)?
            .iter()
            .filter(|r| {
                !producer
                    .claims
                    .iter()
                    .any(|(i, p, _)| *i == r.component && *p == r.point)
            })
            .count();
        if missing != 0 {
            return Err(format!("existing native producer lacks {missing}/{CHILDREN} exact incoming-point endpoints"));
        }
        Ok(())
    }

    pub fn require_virtual_elimination(
        &self,
        pending: &[PendingTape],
        producer: &CheckedProducer,
    ) -> Result<(), String> {
        if producer
            .claims
            .iter()
            .chain(pending.iter().flat_map(|p| p.leaves.iter()))
            .any(|(i, _, _)| *i == self.tape)
        {
            return Err("OPEN: native S1t/D4 and valid/padding consume committed Tape; root/prover must supply an incoming-claim producer without Tape residuals".into());
        }
        Ok(())
    }
}

pub fn absorb_claims(ts: &mut Transcript, claims: &[ComponentClaim]) {
    ts.absorb_u32(dom::MOSAIC, claims.len() as u32);
    for (i, p, v) in claims {
        ts.absorb_u32(dom::MOSAIC, *i as u32);
        ts.absorb_u32(dom::MOSAIC, p.len() as u32);
        for &x in p {
            ts.absorb_field256(dom::MOSAIC, x);
        }
        ts.absorb_field256(dom::MOSAIC, *v);
    }
}

pub fn to_bytes(proof: &BridgeProof) -> Result<Vec<u8>, String> {
    if proof.values.len() != CHILDREN {
        return Err("bridge wire shape".into());
    }
    Ok(proof
        .values
        .iter()
        .flat_map(|x| x.canonical_bytes())
        .collect())
}
pub fn from_bytes(bytes: &[u8]) -> Result<BridgeProof, String> {
    if bytes.len() != 32 * CHILDREN {
        return Err("bridge wire exact length".into());
    }
    Ok(BridgeProof {
        values: bytes
            .chunks_exact(32)
            .map(|x| F256::from_canonical_bytes(x.try_into().unwrap()))
            .collect(),
    })
}
