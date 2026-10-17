// Claim types (STUB mirror of mpoly's contract; swap at sync).
//
// ARCHITECTURE.md §"Shared claim types (mpoly)": every evaluation claim that flows
// between reductions carries a PolyId, a point, and a value; mprove's ledger wires
// producer → consumer. This local mirror keeps mmem self-contained until mpoly
// lands; the shape must stay compatible.

use crate::dep::field::K as StubK;
use StubK as K;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PolyId {
    /// One-hot address component (aux): index of the component within its sequence.
    OhComponent { seq: u16, comp: u16 },
    /// Packed increment column (aux), e.g. inc.ram / inc.tape.
    IncPacked { seq: u16 },
    /// Committed ROM column (preprocess commitment cm_ROM).
    Rom { col: u16 },
    /// Committed initial RAM0 column (preprocess commitment cm_RAM0).
    Ram0,
    /// Direct witness segment (store_copy / lowbits / tape / …).
    Segment(&'static str),
    /// Virtual polynomial discharged downstream (only inside a reduction chain).
    Virtual(&'static str),
}

#[derive(Clone, Debug)]
pub struct VirtualClaim {
    pub poly: PolyId,
    pub point: Vec<K>,
    pub value: K,
}

// ─── M3 integration: mapping onto mpoly::VirtualClaim (same representation) ──
//
// The stub field packs elements as u128 in the polynomial basis of
// x^128+x^7+x^2+x+1 — exactly mfield::K's representation — so conversion is the
// type wrap `mfield::K(bits)` and every identity proven on the stub carries
// over bit-for-bit. `PolyIdShape` maps my per-reduction claim shapes onto the
// real `mpoly::PolyId` (Segment(u32)/Aux(u32)/Rom(u32)/Ram0/Packed(u32));
// marith::layout's SegId/AuxId codes slot in at the ledger wiring.

pub enum PolyIdShape {
    /// one-hot address component: Aux slot per (sequence, component index)
    OhComponent { aux: u32 },
    /// packed increment column (inc.regs / inc.ram / inc.tape)
    IncPacked { packed: u32 },
    /// committed ROM column
    Rom { col: u32 },
    /// committed RAM0 (zero-tail identity applied)
    Ram0,
    /// direct witness segment (store_copy / lowbits / tape …) via SegId code
    Segment { seg: u32 },
}

impl PolyIdShape {
    pub fn to_poly_id(&self) -> mpoly::PolyId {
        match self {
            PolyIdShape::OhComponent { aux } => mpoly::PolyId::Aux(*aux),
            PolyIdShape::IncPacked { packed } => mpoly::PolyId::Packed(*packed),
            PolyIdShape::Rom { col } => mpoly::PolyId::Rom(*col),
            PolyIdShape::Ram0 => mpoly::PolyId::Ram0,
            PolyIdShape::Segment { seg } => mpoly::PolyId::Segment(*seg),
        }
    }
}

/// Wrap a proven claim (point in stub representation) as an mpoly VirtualClaim.
pub fn to_virtual_claim(
    shape: PolyIdShape,
    point: &[StubK],
    value: StubK,
) -> mpoly::VirtualClaim {
    mpoly::VirtualClaim {
        poly: shape.to_poly_id(),
        // D6: mpoly claims are F256; the stub K embeds canonically.
        point: point.iter().map(|&x| mfield::tower256::F256::from_k(mfield::K(x))).collect(),
        value: mfield::tower256::F256::from_k(mfield::K(value)),
    }
}

/// Wrap the raw u128 used by the stub into mfield::K (identity function on bits).
pub fn wrap(x: StubK) -> mfield::K {
    mfield::K(x)
}

#[cfg(test)]
mod integration_tests {
    use super::*;
    use crate::dep::field::{add, frobenius, inv, mul};
    use crate::dep::transcript::RngSource;
    use crate::dep::ChallengeSource;

    /// The stub field IS mfield: same pentanomial basis, so every operation
    /// agrees bit-for-bit (the architecture-required cross-check).
    #[test]
    fn stub_field_matches_mfield() {
        let mut ch = RngSource::new(0x5EED);
        for _ in 0..64 {
            let (a, b) = (ch.challenge_field(), ch.challenge_field());
            let (ma, mb) = (mfield::K(a), mfield::K(b));
            assert_eq!(mul(a, b), ma.mul(mb).0);
            assert_eq!(add(a, b), ma.add(mb).0);
            assert_eq!(frobenius(a), ma.frob(1).0);
            assert_eq!(frobenius(frobenius(a)), ma.frob(2).0);
            if a != 0 {
                assert_eq!(inv(a), ma.inv().0);
            }
        }
    }

    /// The stub MLE utils agree with mpoly's (LSB-first convention matches).
    #[test]
    fn stub_mle_matches_mpoly() {
        let mut ch = RngSource::new(0xBEEF);
        for m in [1usize, 4, 7] {
            let pt: Vec<u128> = (0..m).map(|_| ch.challenge_field()).collect();
            let table: Vec<u128> = (0..(1usize << m)).map(|_| ch.challenge_field()).collect();
            let mine = crate::dep::mle::eval_mle(&table, &pt);
            let theirs = mpoly::mle_eval(
                &table.iter().map(|&x| mfield::K(x)).collect::<Vec<_>>(),
                &pt.iter().map(|&x| mfield::K(x)).collect::<Vec<_>>(),
            );
            assert_eq!(mine, theirs.0);
            let eq_mine = crate::dep::mle::eq_table(&pt);
            let eq_theirs = mpoly::eq_table(&pt.iter().map(|&x| mfield::K(x)).collect::<Vec<_>>());
            for i in 0..eq_mine.len() {
                assert_eq!(eq_mine[i], eq_theirs[i].0);
            }
        }
    }

    /// End-to-end M3 claim mapping: a Twist-regs style claim set becomes
    /// mpoly::VirtualClaim with the right PolyIds.
    #[test]
    fn virtual_claim_mapping() {
        let mut ch = RngSource::new(0x1010);
        let point: Vec<u128> = (0..6).map(|_| ch.challenge_field()).collect();
        let value = ch.challenge_field();
        let vc = to_virtual_claim(PolyIdShape::OhComponent { aux: 7 }, &point, value);
        assert_eq!(vc.poly, mpoly::PolyId::Aux(7));
        assert_eq!(vc.value.0, value);
        assert_eq!(vc.point.len(), 6);
        let vc2 = to_virtual_claim(PolyIdShape::IncPacked { packed: 2 }, &point, value);
        assert_eq!(vc2.poly, mpoly::PolyId::Packed(2));
        let vc3 = to_virtual_claim(PolyIdShape::Ram0, &point, value);
        assert_eq!(vc3.poly, mpoly::PolyId::Ram0);
        let vc4 = to_virtual_claim(PolyIdShape::Rom { col: 3 }, &point, value);
        assert_eq!(vc4.poly, mpoly::PolyId::Rom(3));
        let vc5 = to_virtual_claim(PolyIdShape::Segment { seg: 11 }, &point, value);
        assert_eq!(vc5.poly, mpoly::PolyId::Segment(11));
    }
}
