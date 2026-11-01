//! Consume ALL effective register-index bits from verified Twist captures.
//! Native memwire must retain the INITIAL cycle point at each bitbind; the
//! terminal sumcheck point is not a substitute. See the proposed owner patch.
//! The ECALL/D4 address map is checked at Boolean cycles before MLE folding.

use super::{Catalog, NativeClaim};
use crate::memshape256::{Factor, Product, TableFactor};
use super::super::{ScProof, ShoutSpec, ShoutPublic, FacKind, fac, tab256, pref, sc_prove};
use marith::layout::{flags_bits, SegId};
use mfield::tower256::F256 as F;
use mhash::{dom, Transcript};
use mspartan::WitnessBits;

#[derive(Clone, Debug)]
pub struct PortCapture {
    pub cycle: Vec<F>,
    pub bits: [F; 6],
}

/// Fixed port order: read Rs1, read Rs2, write Rd. The owner constructs this
/// from successful Twist verification, including its locally sampled points.
#[derive(Clone, Debug)]
pub struct IndexInputs {
    pub ports: [PortCapture; 3],
}

impl IndexInputs {
    pub fn from_verified_captures(log_t: usize, captures: Vec<PortCapture>) -> Result<Self, String> {
        let ports: [PortCapture;3] = captures.try_into().map_err(|_| "Shout index ALL three verified port captures required")?;
        if ports.iter().any(|p| p.cycle.len() != log_t) { return Err("Shout index original cycle point shape".into()); }
        Ok(Self { ports })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Atom { segment: SegId, relative: u32, complement: bool }

struct Builder<'a> {
    catalog: &'a Catalog,
    witness: Option<&'a WitnessBits>,
    atoms: Vec<Atom>,
    products: Vec<Product>,
}

impl Builder<'_> {
    fn atom(&mut self, segment: SegId, relative: u32, complement: bool) -> Factor {
        let atom = Atom { segment, relative, complement };
        let id = self.atoms.iter().position(|a| *a == atom).unwrap_or_else(|| {
            self.atoms.push(atom); self.atoms.len() - 1
        });
        let n = self.catalog.layout().log_t as usize;
        let col = self.catalog.layout().col_base(segment) as usize + relative as usize;
        let vals = self.witness.map_or_else(Vec::new, |w| (0..1 << n).map(|row| {
            let bit = w.bit(row, col) ^ complement as u8;
            if bit == 0 { F::ZERO } else { F::ONE }
        }).collect());
        Factor::Table(TableFactor { id, vars: (0..n).collect(), vals })
    }

    fn term(&mut self, cycle: &[F], beta: F, mut factors: Vec<Factor>) {
        factors.push(Factor::Eq { tau: cycle.to_vec(), first_var: 0 });
        factors.push(Factor::Const(beta));
        self.products.push(Product { factors });
    }
}

fn validate(catalog: &Catalog, inputs: &IndexInputs) -> Result<(), String> {
    if inputs.ports.iter().any(|p| p.cycle.len() != catalog.layout().log_t as usize) {
        return Err("Shout index capture original cycle dimensions".into());
    }
    Ok(())
}

fn specification(catalog: &Catalog, inputs: &IndexInputs, witness: Option<&WitnessBits>,
    tr: &mut Transcript) -> Result<(ShoutSpec, Vec<Atom>), String>
{
    validate(catalog, inputs)?;
    if witness.is_some_and(|w| w.rows() != 1 << catalog.layout().log_t
        || w.w_vars() < catalog.layout().total_cols() as usize) {
        return Err("Shout index bridge source dimensions".into());
    }
    let mut frame = b"SHOUT-EFFECTIVE-REGISTER-INDICES-V1".to_vec();
    frame.extend_from_slice(&catalog.cm_g); frame.extend_from_slice(&catalog.cm_rom);
    frame.extend_from_slice(&catalog.layout().a_rom.to_le_bytes());
    frame.extend_from_slice(&catalog.layout().log_t.to_le_bytes());
    for (port, p) in inputs.ports.iter().enumerate() {
        frame.extend_from_slice(&(port as u32).to_le_bytes());
        for value in p.cycle.iter().chain(&p.bits) { frame.extend_from_slice(&value.canonical_bytes()); }
    }
    tr.absorb_bytes(dom::SHOUT, &frame);
    let beta: Vec<_> = (0..18).map(|_| tr.challenge_field256(dom::SHOUT)).collect();
    let mut builder = Builder { catalog, witness, atoms: vec![], products: vec![] };
    let ecall = mvm::rom::class_lane::ECALL as u32;
    let e1 = flags_bits::ECALL_OH + marith::visa::ecall_kind::GET_LEN;
    let e2 = flags_bits::ECALL_OH + marith::visa::ecall_kind::READ_INPUT;
    for port in 0..2 {
        let register = if port == 0 { 17 } else { 10 };
        let field = if port == 0 { 22 } else { 28 };
        for bit in 0..6 {
            let b = beta[port * 6 + bit];
            if register >> bit & 1 == 1 {
                let e = builder.atom(SegId::Fetch, ecall, false);
                builder.term(&inputs.ports[port].cycle, b, vec![e]);
            }
            let ebar = builder.atom(SegId::Fetch, ecall, true);
            let raw = builder.atom(SegId::Fetch, field + bit as u32, false);
            builder.term(&inputs.ports[port].cycle, b, vec![ebar, raw]);
        }
    }
    for bit in 0..6 {
        let b = beta[12 + bit];
        // e1/e2 are already class-gated by the dual relations, and disjoint.
        if 10 >> bit & 1 == 1 {
            for e in [e1, e2] {
                let e = builder.atom(SegId::Flags, e, false);
                builder.term(&inputs.ports[2].cycle, b, vec![e]);
            }
        }
        for gate in [None, Some(e1), Some(e2)] {
            let mut factors = vec![builder.atom(SegId::Flags, flags_bits::WEFF, false),
                builder.atom(SegId::Fetch, 16 + bit as u32, false)];
            if let Some(gate) = gate { factors.push(builder.atom(SegId::Flags, gate, false)); }
            builder.term(&inputs.ports[2].cycle, b, factors);
            if bit == 5 {
                // rd=0 maps to cell32 on a value-producing non-input row.
                let mut factors = vec![builder.atom(SegId::Flags, flags_bits::WEFF, false)];
                for i in 0..6 { factors.push(builder.atom(SegId::Fetch, 16 + i, true)); }
                if let Some(gate) = gate { factors.push(builder.atom(SegId::Flags, gate, false)); }
                builder.term(&inputs.ports[2].cycle, b, factors);
            }
        }
    }
    let claim = inputs.ports.iter().flat_map(|p| p.bits).zip(beta)
        .fold(F::ZERO, |v, (x, b)| v + x * b);
    // The legacy Twist driver caps degree at7. The discarded-rd mapping
    // has degree9, so use the existing shared compact engine (cap40),
    // retaining all actual factors, public checks and full F256 finals.
    let n = catalog.layout().log_t as usize;
    let mut spec = ShoutSpec::new(n, witness.is_some());
    spec.expected_sum = claim;
    for product in builder.products {
        spec.product(product.factors.into_iter().map(|f| match f {
            Factor::Table(t) => Ok(fac(FacKind::Base(t.id as u32, t.vars.clone()), tab256(t.vals, t.vars))),
            Factor::Eq { tau, first_var } => Err(ShoutPublic::Eq(tau, (first_var..n).collect())),
            Factor::Const(v) => Err(ShoutPublic::Const(v)),
        }).collect());
    }
    Ok((spec, builder.atoms))
}

fn finals(catalog: &Catalog, atoms: &[Atom], claims: Vec<(u32,Vec<F>,F)>) -> Result<Vec<NativeClaim>, String> {
    // Preserve every occurrence. A zero product never excuses a terminal
    // from the common-commitment or subsequent virtual discharge.
    let seen: std::collections::BTreeSet<_> = claims.iter().map(|c| c.0 as usize).collect();
    if seen != (0..atoms.len()).collect() { return Err("Shout index bridge ALL source atoms required".into()); }
    claims.into_iter().map(|(id, rho, mut value)| {
        let a = atoms.get(id as usize).ok_or("Shout index bridge source atom identity")?;
        if a.complement { value = value + F::ONE; }
        catalog.column(a.segment, a.relative, &rho, value)
    }).collect()
}

pub fn prove(catalog: &Catalog, inputs: &IndexInputs, witness: &WitnessBits, tr: &mut Transcript)
    -> Result<(ScProof, Vec<NativeClaim>), String>
{
    let (spec, atoms) = specification(catalog, inputs, Some(witness), tr)?;
    let (proof, raw) = sc_prove(&spec.sc, None, tr);
    let claims = finals(catalog, &atoms, raw)?;
    Ok((proof, claims))
}

pub fn verify(catalog: &Catalog, inputs: &IndexInputs, proof: &ScProof, tr: &mut Transcript)
    -> Result<Vec<NativeClaim>, String>
{
    let (spec, atoms) = specification(catalog, inputs, None, tr)?;
    let claims = spec.verify(proof, tr)?;
    finals(catalog, &atoms, claims)
}
