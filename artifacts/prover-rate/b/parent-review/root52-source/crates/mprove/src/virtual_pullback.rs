//! Claim-taking Shout, address and state identities using the canonical compact
//! sumcheck engine. These reductions introduce no commitments. All returned
//! evaluations remain obligations for the single terminal PCS argument.
//!
//! Source: Magnetar §§4.4, 5.3–5.5. State uses the existing committed IncState
//! and initial key state: In(j)=initial+sum_{u<j}IncState(u), Out(j)=In(j)+Inc(j).
use crate::memstages::{fac, sc_prove, sc_verify, FacKind, Factor, ScProof, ScSpec, AUX_OHF};
use marith::layout::{Layout, SegId};
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mpoly::{PolyId, VirtualClaim};
use msumcheck::CFactor;
use std::sync::Arc;

#[derive(Clone)]
enum Public {
    Constant(F256),
    Eq(Vec<F256>),
    Linear(Vec<F256>),
    Prefix { cycle: Vec<F256>, inclusive: bool },
}
impl Public {
    fn eval(&self, point: &[F256]) -> F256 {
        match self {
            Self::Constant(v) => *v,
            Self::Eq(r) => mpoly::eq_points256(r, point),
            Self::Linear(w) => w
                .iter()
                .zip(point)
                .fold(F256::ZERO, |v, (&w, &x)| v + w * x),
            Self::Prefix { cycle, inclusive } => {
                let lt = crate::memshape256::lt_mle(point, cycle);
                if *inclusive {
                    lt + mpoly::eq_points256(point, cycle)
                } else {
                    lt
                }
            }
        }
    }
    fn factor(&self, pos: &[usize], materialize: bool) -> CFactor {
        if !materialize {
            return CFactor::Const { v: F256::ZERO };
        }
        let table = match self {
            Self::Eq(r) => mpoly::eq_table256(r),
            _ => (0..1usize << pos.len())
                .map(|i| {
                    let p = (0..pos.len())
                        .map(|b| {
                            if (i >> b) & 1 == 1 {
                                F256::ONE
                            } else {
                                F256::ZERO
                            }
                        })
                        .collect::<Vec<_>>();
                    self.eval(&p)
                })
                .collect(),
        };
        CFactor::Tab {
            src: Arc::new(table),
            pos: pos.to_vec(),
        }
    }
}
struct Target {
    poly: PolyId,
    tail_zeros: usize,
    prefix: Vec<F256>,
    witness_subcube: Option<crate::virtual_discharge::WitnessLocation>,
}
struct Spec {
    vars: usize,
    claim: F256,
    domain: u32,
    factors: Vec<Vec<Factor>>,
    public: Vec<(usize, Vec<usize>, Public)>,
    targets: Vec<Target>,
    driver: Option<CFactor>,
    materialize: bool,
}
impl Spec {
    fn new(vars: usize, claim: F256, domain: u32, materialize: bool) -> Self {
        Self {
            vars,
            claim,
            domain,
            materialize,
            factors: vec![vec![]],
            public: vec![],
            targets: vec![],
            driver: None,
        }
    }
    fn public(&mut self, pos: Vec<usize>, public: Public) {
        let index = self.factors.iter().map(Vec::len).sum();
        let cf = public.factor(&pos, self.materialize);
        self.factors
            .last_mut()
            .unwrap()
            .push(fac(FacKind::Derived(pos.clone()), cf));
        self.public.push((index, pos, public));
    }
    fn committed(&mut self, poly: PolyId, pos: Vec<usize>, cf: CFactor, tail_zeros: usize) {
        // Base slot is local factor metadata, never a new polynomial registry.
        let slot = self.targets.len() as u32;
        self.targets.push(Target {
            poly,
            tail_zeros,
            prefix: vec![],
            witness_subcube: None,
        });
        self.factors
            .last_mut()
            .unwrap()
            .push(fac(FacKind::Base(slot, pos), cf));
    }
    fn prove(&self, tr: &mut Transcript) -> ScProof {
        let mut drivers = vec![None; self.factors.len()];
        drivers[0] = self.driver.clone();
        let spec = ScSpec {
            num_vars: self.vars,
            claim: K::ZERO,
            domv: self.domain,
            products: self.factors.clone(),
            public_tabs: vec![],
            drivers,
        };
        sc_prove(&spec, None, tr).0
    }
    fn verify(&self, tr: &mut Transcript, proof: &ScProof) -> Result<Vec<VirtualClaim>, String> {
        self.verify_located(tr, proof)
            .map(|v| v.into_iter().map(|c| c.claim).collect())
    }
    fn verify_located(
        &self,
        tr: &mut Transcript,
        proof: &ScProof,
    ) -> Result<Vec<crate::virtual_discharge::LocatedClaim>, String> {
        let kinds = self
            .factors
            .iter()
            .map(|p| p.iter().map(|f| f.kind.clone()).collect())
            .collect::<Vec<_>>();
        let (rho, claims) = sc_verify(
            &kinds,
            self.vars,
            self.vars,
            self.claim,
            self.domain,
            &[],
            proof,
            tr,
            None,
        )?;
        for (index, pos, pub_) in &self.public {
            let p = pos.iter().map(|&i| rho[i]).collect::<Vec<_>>();
            if proof.finals[*index] != pub_.eval(&p) {
                return Err("virtual pullback public terminal mismatch".into());
            }
        }
        Ok(claims
            .into_iter()
            .map(|(slot, mut point, value)| {
                let t = &self.targets[slot as usize];
                point.splice(0..0, t.prefix.iter().copied());
                point.resize(point.len() + t.tail_zeros, F256::ZERO);
                crate::virtual_discharge::LocatedClaim {
                    claim: VirtualClaim {
                        poly: t.poly,
                        point,
                        value,
                    },
                    witness_subcube: t.witness_subcube,
                }
            })
            .collect())
    }
}
fn request<'a>(
    tr: &mut Transcript,
    layout: &Layout,
    claim: &'a VirtualClaim,
    segment: SegId,
    domain: u32,
) -> Result<(&'a [F256], &'a [F256]), String> {
    let n = layout.log_t as usize;
    let c = layout.alloc_width(segment).trailing_zeros() as usize;
    if n > 24
        || layout.a_rom == 0
        || layout.a_rom > 24
        || layout.a_ram != 30
        || claim.poly != PolyId::Segment(segment.code())
        || claim.point.len() != n + c
    {
        return Err("virtual pullback consumer/point/geometry mismatch".into());
    }
    tr.absorb_bytes(domain, b"Magnetar/virtual-pullback/v1");
    for v in [
        layout.a_rom,
        layout.a_ram,
        layout.log_t,
        segment.code(),
        c as u32,
    ] {
        tr.absorb_u32(domain, v);
    }
    for &r in &claim.point {
        tr.absorb_field256(domain, r);
    }
    tr.absorb_field256(domain, claim.value);
    Ok((&claim.point[..n], &claim.point[n..]))
}
fn zero() -> CFactor {
    CFactor::Const { v: F256::ZERO }
}
fn support_check(support: &[u64], lt: usize, la: usize) -> Result<(), String> {
    if support.windows(2).any(|w| w[0] >= w[1]) || support.iter().any(|&i| i >= 1u64 << (lt + la)) {
        return Err("malformed fetch-address support".into());
    }
    Ok(())
}
fn shout_spec(
    tr: &mut Transcript,
    layout: &Layout,
    incoming: &VirtualClaim,
    support: Option<&[u64]>,
    rom: Option<&[u8]>,
) -> Result<Spec, String> {
    let segment = match incoming.poly {
        PolyId::Segment(c) if c == SegId::Pc.code() => SegId::Pc,
        PolyId::Segment(c) if c == SegId::Fetch.code() => SegId::Fetch,
        _ => return Err("claim is not owned by Shout".into()),
    };
    let (cycle, column) = request(tr, layout, incoming, segment, dom::SHOUT)?;
    let (lt, la) = (layout.log_t as usize, layout.a_rom as usize);
    let lw = layout.alloc_width(SegId::Fetch).trailing_zeros() as usize;
    let materialize = support.is_some();
    if let Some(s) = support {
        support_check(s, lt, la)?;
    }
    let up: Vec<_> = (0..lt).collect();
    let mp: Vec<_> = (lt..lt + la).collect();
    let bp: Vec<_> = (lt + la..lt + la + lw).collect();
    let ohpos: Vec<_> = (0..lt + la).collect();
    let oh = if let Some(s) = support {
        CFactor::sparse8(s.to_vec(), ohpos.clone())
    } else {
        zero()
    };
    let vars = if segment == SegId::Fetch {
        lt + la + lw
    } else {
        lt + la
    };
    let mut spec = Spec::new(vars, incoming.value, dom::SHOUT, materialize);
    spec.public(up, Public::Eq(cycle.to_vec()));
    spec.committed(PolyId::Aux(AUX_OHF), ohpos, oh.clone(), 0);
    spec.driver = if materialize { Some(oh) } else { None };
    if segment == SegId::Pc {
        let w = mpoly::eq_table256(column);
        spec.public(mp, Public::Linear(w[..la].to_vec()));
    } else {
        spec.public(bp.clone(), Public::Eq(column.to_vec()));
        let rp: Vec<_> = mp.into_iter().chain(bp).collect();
        let len = 1usize << (la + lw);
        let cf = if let Some(rom) = rom {
            if rom.len() < len || rom.iter().any(|&b| b > 1) {
                return Err("malformed committed ROM bits".into());
            }
            CFactor::tab8(&rom[..len], rp.clone())
        } else if materialize {
            return Err("missing committed ROM bits".into());
        } else {
            zero()
        };
        spec.committed(PolyId::Rom(0), rp, cf, 13usize.saturating_sub(la + lw));
    }
    Ok(spec)
}
/// Prove a Pc or Fetch evaluation directly from existing OHF/ROM components.
/// OHF exact-one/address ownership is a separate mandatory consumer obligation.
pub fn prove_shout_claim(
    tr: &mut Transcript,
    layout: &Layout,
    incoming: &VirtualClaim,
    support: &[u64],
    rom: &[u8],
) -> Result<ScProof, String> {
    Ok(shout_spec(tr, layout, incoming, Some(support), Some(rom))?.prove(tr))
}
pub fn verify_shout_claim(
    tr: &mut Transcript,
    layout: &Layout,
    incoming: &VirtualClaim,
    proof: &ScProof,
) -> Result<Vec<VirtualClaim>, String> {
    shout_spec(tr, layout, incoming, None, None)?.verify(tr, proof)
}

fn state_spec(
    tr: &mut Transcript,
    layout: &Layout,
    incoming: &VirtualClaim,
    entry: u32,
    inc: Option<&[u8]>,
) -> Result<Spec, String> {
    let segment = match incoming.poly {
        PolyId::Segment(c) if c == SegId::StateIn.code() => SegId::StateIn,
        PolyId::Segment(c) if c == SegId::StateOut.code() => SegId::StateOut,
        _ => return Err("claim is not owned by state prefix consumer".into()),
    };
    let (cycle, col) = request(tr, layout, incoming, segment, dom::TWIST)?;
    if (entry as u64) >= 1u64 << layout.a_rom {
        return Err("state entry outside micro-PC geometry".into());
    }
    tr.absorb_u32(dom::TWIST, entry);
    let weights = mpoly::eq_table256(col);
    let initial = (0..layout.a_rom as usize)
        .filter(|&i| (entry >> i) & 1 == 1)
        .fold(F256::ZERO, |v, i| v + weights[i]);
    let width = col.len();
    let lt = cycle.len();
    let mut spec = Spec::new(
        width + lt,
        incoming.value + initial,
        dom::TWIST,
        inc.is_some(),
    );
    spec.public((0..width).collect(), Public::Eq(col.to_vec()));
    spec.public(
        (width..width + lt).collect(),
        Public::Prefix {
            cycle: cycle.to_vec(),
            inclusive: segment == SegId::StateOut,
        },
    );
    let pos: Vec<_> = (0..width + lt).collect();
    let cf = if let Some(bits) = inc {
        if bits.len() != 1usize << (width + lt) || bits.iter().any(|&b| b > 1) {
            return Err("malformed IncState bits".into());
        }
        CFactor::tab8(bits, pos.clone())
    } else {
        zero()
    };
    spec.committed(PolyId::Segment(SegId::IncState.code()), pos, cf, 0);
    Ok(spec)
}
pub fn prove_state_claim(
    tr: &mut Transcript,
    layout: &Layout,
    incoming: &VirtualClaim,
    entry: u32,
    inc_bits: &[u8],
) -> Result<ScProof, String> {
    Ok(state_spec(tr, layout, incoming, entry, Some(inc_bits))?.prove(tr))
}
pub fn verify_state_claim(
    tr: &mut Transcript,
    layout: &Layout,
    incoming: &VirtualClaim,
    entry: u32,
    proof: &ScProof,
) -> Result<Vec<VirtualClaim>, String> {
    state_spec(tr, layout, incoming, entry, None)?.verify(tr, proof)
}

fn ram_address_spec(
    tr: &mut Transcript,
    layout: &Layout,
    incoming: &VirtualClaim,
    components: Option<&[msumcheck::BitTab]>,
) -> Result<Spec, String> {
    use crate::memwire256::{AUX_OH_RAMW, RAM_A, RAM_D};
    let (cycle, col) = request(tr, layout, incoming, SegId::RamWa, dom::TWIST)?;
    let n = cycle.len();
    let w = RAM_A / RAM_D;
    let column_weights = mpoly::eq_table256(col);
    if col.len() != 5 || components.is_some_and(|v| v.len() != RAM_D) {
        return Err("RAM address consumer geometry".into());
    }
    let mut spec = Spec::new(w + n, incoming.value, dom::TWIST, components.is_some());
    // RamWa is an aligned BYTE address: the 27-bit Twist word address
    // occupies byte-address bits3..29; low3 and padding bits30..31 are zero.
    for i in 0..RAM_D {
        if i > 0 {
            spec.factors.push(vec![]);
        }
        spec.public((w..w + n).collect(), Public::Eq(cycle.to_vec()));
        spec.public(
            (0..w).collect(),
            Public::Linear(column_weights[3 + i * w..3 + (i + 1) * w].to_vec()),
        );
        let pos: Vec<_> = (0..w + n).collect();
        let cf = if let Some(tabs) = components {
            if tabs[i].bits != 1usize << (w + n) {
                return Err("RAM address component dimension".into());
            }
            CFactor::Tab8p {
                src: Arc::new(tabs[i].clone()),
                pos: pos.clone(),
            }
        } else {
            zero()
        };
        spec.committed(PolyId::Aux(AUX_OH_RAMW + i as u32), pos, cf, 0);
    }
    Ok(spec)
}
pub fn prove_ram_address_claim(
    tr: &mut Transcript,
    layout: &Layout,
    incoming: &VirtualClaim,
    write_address_components: &[msumcheck::BitTab],
) -> Result<ScProof, String> {
    Ok(ram_address_spec(tr, layout, incoming, Some(write_address_components))?.prove(tr))
}
pub fn verify_ram_address_claim(
    tr: &mut Transcript,
    layout: &Layout,
    incoming: &VirtualClaim,
    proof: &ScProof,
) -> Result<Vec<VirtualClaim>, String> {
    ram_address_spec(tr, layout, incoming, None)?.verify(tr, proof)
}

/// Exact-one obligation for the same committed OHF used by the claim-taking
/// Shout reduction. Reuses the existing shared F256 collision/nonempty proofs.
/// The PCS checks all returned claims against OHF; no Pc/Fetch commitment is
/// used to justify this refinement.
pub struct ShoutAddressProof {
    pub collision: crate::memshape256::OnehotSc,
    pub nonempty: crate::memshape256::BoundSc,
}
impl ShoutAddressProof {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::new();
        crate::wire::put_u32(&mut b, 1);
        crate::wire::put_fields256(&mut b, &self.collision.r);
        crate::wire::put_fields256(&mut b, &self.collision.r_prime);
        crate::wire::put_field256(&mut b, self.collision.big_c);
        crate::memwire256::put_sc(&mut b, &self.collision.sc);
        crate::memwire256::put_sc(&mut b, &self.nonempty);
        b
    }
    pub fn from_bytes(bytes: &[u8], layout: &Layout) -> Result<Self, String> {
        if layout.a_rom == 0 || layout.a_rom > 24 || layout.log_t > 24 {
            return Err("Shout address codec geometry".into());
        }
        let mut r = crate::wire::SectionReader::new(bytes);
        if r.u32().map_err(|e| e.to_string())? != 1 {
            return Err("Shout address codec version".into());
        }
        let a = layout.a_rom as usize;
        let first = r.fields256(a).map_err(|e| e.to_string())?;
        let second = r.fields256(a).map_err(|e| e.to_string())?;
        let big_c = r.field256().map_err(|e| e.to_string())?;
        let collision = crate::memwire256::get_sc(&mut r)?;
        let nonempty = crate::memwire256::get_sc(&mut r)?;
        if !r.done()
            || collision.rho.len() != layout.log_t as usize
            || nonempty.rho.len() != layout.log_t as usize + a
        {
            return Err("Shout address codec dimensions/trailing bytes".into());
        }
        Ok(Self {
            collision: crate::memshape256::OnehotSc {
                sc: collision,
                r: first,
                r_prime: second,
                big_c,
            },
            nonempty,
        })
    }
}
fn shout_address_prefix(tr: &mut Transcript, layout: &Layout) -> Result<(), String> {
    if layout.log_t > 24 || layout.a_rom == 0 || layout.a_rom > 24 {
        return Err("Shout exact-one geometry".into());
    }
    tr.absorb_bytes(dom::SHOUT, b"Magnetar/Shout/committed-address-exact-one/v1");
    tr.absorb_u32(dom::SHOUT, layout.log_t);
    tr.absorb_u32(dom::SHOUT, layout.a_rom);
    Ok(())
}
pub fn prove_shout_address(
    tr: &mut Transcript,
    layout: &Layout,
    addresses: &[usize],
) -> Result<ShoutAddressProof, String> {
    shout_address_prefix(tr, layout)?;
    let (n, a) = (layout.log_t as usize, layout.a_rom as usize);
    if addresses.len() != 1usize << n || addresses.iter().any(|&i| i >= 1usize << a) {
        return Err("malformed Shout addresses".into());
    }
    Ok(ShoutAddressProof {
        collision: crate::memshape256::onehot_prove_at(tr, addresses, 0, a, n),
        nonempty: crate::memshape256::nonempty_prove_at(tr, addresses, 0, a, n),
    })
}
pub fn verify_shout_address(
    tr: &mut Transcript,
    layout: &Layout,
    proof: &ShoutAddressProof,
) -> Result<Vec<VirtualClaim>, String> {
    shout_address_prefix(tr, layout)?;
    let (n, a) = (layout.log_t as usize, layout.a_rom as usize);
    crate::memshape256::onehot_verify(tr, a, n, &proof.collision)?;
    crate::memshape256::nonempty_verify(tr, a, n, &proof.nonempty)?;
    let mut claims = Vec::new();
    for (slot, r) in [(0, &proof.collision.r), (1, &proof.collision.r_prime)] {
        let point = [proof.collision.sc.rho.clone(), r.clone()].concat();
        claims.push(VirtualClaim {
            poly: PolyId::Aux(AUX_OHF),
            point,
            value: proof.collision.sc.claim(slot)?,
        });
    }
    let point = [
        proof.nonempty.rho[a..].to_vec(),
        proof.nonempty.rho[..a].to_vec(),
    ]
    .concat();
    claims.push(VirtualClaim {
        poly: PolyId::Aux(AUX_OHF),
        point,
        value: proof.nonempty.claim(0)?,
    });
    Ok(claims)
}

// Effective port/address linkage. These expressions use the existing CPU
// witness, not fresh address witnesses. Their terminal Fetch evaluations go
// back to Shout; Alu/Flags evaluations go to the common PCS.
type Monomial = (F256, Vec<(SegId, u32)>);
fn effective_address_terms(
    regs: bool,
    sequence: usize,
    bit: usize,
) -> Vec<(u8, Vec<(SegId, u32)>)> {
    use marith::layout::flags_bits;
    use marith::visa::alu_bits;
    use mvm::rom::class_lane;
    let ec = (SegId::Fetch, class_lane::ECALL as u32);
    if !regs {
        let sum = (SegId::Alu, alu_bits::SUM + 3 + bit as u32);
        let store = (SegId::Fetch, class_lane::STORE as u32);
        return if sequence == 0 {
            vec![
                (1, vec![(SegId::Fetch, class_lane::LOAD as u32), sum]),
                (1, vec![store, sum]),
            ]
        } else {
            vec![(1, vec![store, sum])]
        };
    }
    if sequence < 2 {
        let port = if sequence == 0 { 17usize } else { 10 };
        let rd = (
            SegId::Fetch,
            if sequence == 0 { 22 } else { 28 } + bit as u32,
        );
        let mut terms = vec![(1, vec![rd]), (1, vec![ec, rd])];
        if (port >> bit) & 1 == 1 {
            terms.push((1, vec![ec]));
        }
        return terms;
    }
    let we = (SegId::Flags, flags_bits::WEFF);
    if bit < 5 {
        let rd = (SegId::Fetch, 16 + bit as u32);
        let mut terms = vec![(1, vec![we, rd]), (1, vec![we, ec, rd])];
        if (10usize >> bit) & 1 == 1 {
            terms.push((1, vec![we, ec]));
        }
        return terms;
    }
    // rd=0 writes the temporary cell32. WEO[3] is the R1CS-bound low5
    // zero test. rd_bit5 OR WEO[3] handles both rd=0 and the existing
    // temporary-register encodings, without assuming the sixth bit is zero.
    let high = (SegId::Fetch, 21);
    let zero = (SegId::Alu, alu_bits::WEO + 3);
    vec![
        (1, vec![we, high]),
        (1, vec![we, zero]),
        (1, vec![we, high, zero]),
        (1, vec![we, ec, high]),
        (1, vec![we, ec, zero]),
        (1, vec![we, ec, high, zero]),
    ]
}
fn witness_column(
    spec: &mut Spec,
    layout: &Layout,
    seg: SegId,
    offset: u32,
    witness: Option<&mspartan::WitnessBits>,
) -> Result<(), String> {
    let absolute = layout.col_base(seg) + offset as u64;
    let cube = layout
        .seg_subcubes()
        .into_iter()
        .find(|s| {
            s.id == Some(seg) && absolute >= s.start && absolute < s.start + (1u64 << s.log_len)
        })
        .ok_or("effective address column outside witness segment")?;
    let n = layout.log_t as usize;
    let pos = (0..n).collect::<Vec<_>>();
    let cf = if let Some(w) = witness {
        if w.rows() != 1usize << n || absolute as usize >= w.w_vars() {
            return Err("effective address witness geometry".into());
        }
        let bits = (0..1usize << n)
            .map(|j| w.bit_padded(j, absolute as usize))
            .collect::<Vec<_>>();
        CFactor::tab8(&bits, pos.clone())
    } else {
        zero()
    };
    spec.committed(PolyId::Segment(seg.code()), pos, cf, 0);
    let offset = absolute - cube.start;
    spec.targets.last_mut().unwrap().prefix = (0..cube.log_len)
        .map(|i| {
            if (offset >> i) & 1 == 1 {
                F256::ONE
            } else {
                F256::ZERO
            }
        })
        .collect();
    spec.targets.last_mut().unwrap().witness_subcube =
        Some(crate::virtual_discharge::WitnessLocation {
            start: cube.start,
            log_columns: cube.log_len,
        });
    Ok(())
}
fn address_link_spec(
    tr: &mut Transcript,
    layout: &Layout,
    params: &crate::memwire256::TwistStageParams,
    address: &crate::virtual_discharge::AddressObligation,
    witness: Option<&mspartan::WitnessBits>,
) -> Result<Spec, String> {
    crate::virtual_discharge::value_codes(params)?;
    if params.n != layout.log_t as usize
        || address.sequence > params.p
        || address.bits.len() != params.a
        || address.cycle_point.len() != params.n
        || params.n > 24
    {
        return Err("effective address obligation geometry/owner".into());
    }
    tr.absorb_bytes(dom::TWIST, b"Magnetar/Twist/effective-CPU-address/v1");
    for v in [
        layout.a_rom,
        layout.log_t,
        params.regs as u32,
        address.sequence as u32,
        params.a as u32,
    ] {
        tr.absorb_u32(dom::TWIST, v);
    }
    for &v in address.cycle_point.iter().chain(&address.bits) {
        tr.absorb_field256(dom::TWIST, v);
    }
    let gamma = (0..params.a)
        .map(|_| tr.challenge_field256(dom::TWIST))
        .collect::<Vec<_>>();
    let claim = gamma
        .iter()
        .zip(&address.bits)
        .fold(F256::ZERO, |v, (&g, &b)| v + g * b);
    let mut terms: Vec<Monomial> = Vec::new();
    for (i, &g) in gamma.iter().enumerate() {
        for (coefficient, columns) in effective_address_terms(params.regs, address.sequence, i) {
            if coefficient != 0 {
                terms.push((g, columns));
            }
        }
    }
    let mut spec = Spec::new(params.n, claim, dom::TWIST, witness.is_some());
    for (i, (coefficient, columns)) in terms.into_iter().enumerate() {
        if i > 0 {
            spec.factors.push(vec![]);
        }
        spec.public(
            (0..params.n).collect(),
            Public::Eq(address.cycle_point.clone()),
        );
        spec.public(vec![], Public::Constant(coefficient));
        for (seg, offset) in columns {
            witness_column(&mut spec, layout, seg, offset, witness)?;
        }
    }
    Ok(spec)
}
/// Bind one verified Twist address-bit obligation to the actual CPU ports and
/// effective LOAD/STORE byte address. Every returned Fetch request still goes
/// to claim-taking Shout. No address value is assumed or silently discarded.
pub fn prove_twist_address_link(
    tr: &mut Transcript,
    layout: &Layout,
    params: &crate::memwire256::TwistStageParams,
    address: &crate::virtual_discharge::AddressObligation,
    witness: &mspartan::WitnessBits,
) -> Result<ScProof, String> {
    Ok(address_link_spec(tr, layout, params, address, Some(witness))?.prove(tr))
}
pub fn verify_twist_address_link(
    tr: &mut Transcript,
    layout: &Layout,
    params: &crate::memwire256::TwistStageParams,
    address: &crate::virtual_discharge::AddressObligation,
    proof: &ScProof,
) -> Result<Vec<crate::virtual_discharge::LocatedClaim>, String> {
    address_link_spec(tr, layout, params, address, None)?.verify_located(tr, proof)
}
