// Per-reduction polynomial names mapped onto the shared mpoly F256 claim contract.
//
// ARCHITECTURE.md §"Shared claim types (mpoly)": every evaluation claim that flows
// between reductions carries a PolyId, a point, and a value; mprove's ledger wires
// producer → consumer. Both point coordinates and values use shared F256.

use crate::dep::field::K;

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

// Mapping onto the shared F256 mpoly claim interface.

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

/// Map a memory claim without changing either limb of any point or value.
pub fn to_virtual_claim(shape: PolyIdShape, point: &[K], value: K) -> mpoly::VirtualClaim {
    mpoly::VirtualClaim {
        poly: shape.to_poly_id(),
        point: point.to_vec(),
        value,
    }
}

/// Compatibility name for the now-identical shared challenge field type.
pub const fn wrap(x: K) -> K {
    x
}

#[cfg(test)]
mod integration_tests {
    use super::*;
    use crate::dep::transcript::RngSource;
    use crate::dep::ChallengeSource;

    /// Memory MLE helpers agree with mpoly over full F256 points and tables.
    #[test]
    fn f256_mle_matches_mpoly() {
        let mut ch = RngSource::new(0xBEEF);
        for m in [1usize, 4, 7] {
            let pt: Vec<K> = (0..m).map(|_| ch.challenge_field()).collect();
            let table: Vec<K> = (0..(1usize << m)).map(|_| ch.challenge_field()).collect();
            let mine = crate::dep::mle::eval_mle(&table, &pt);
            let theirs = mpoly::fold_table256(&table, &pt);
            assert_eq!(mine, theirs);
            let eq_mine = crate::dep::mle::eq_table(&pt);
            let eq_theirs = mpoly::eq_table256(&pt);
            for i in 0..eq_mine.len() {
                assert_eq!(eq_mine[i], eq_theirs[i]);
            }
        }
    }

    /// End-to-end M3 claim mapping: a Twist-regs style claim set becomes
    /// mpoly::VirtualClaim with the right PolyIds.
    #[test]
    fn virtual_claim_mapping() {
        let mut ch = RngSource::new(0x1010);
        let point: Vec<K> = (0..6).map(|_| ch.challenge_field()).collect();
        let value = ch.challenge_field();
        let vc = to_virtual_claim(PolyIdShape::OhComponent { aux: 7 }, &point, value);
        assert_eq!(vc.poly, mpoly::PolyId::Aux(7));
        assert_eq!(vc.value, value);
        assert_eq!(vc.point, point);
        assert!(point.iter().all(|x| x.hi != mfield::K::ZERO));
        assert_ne!(value.hi, mfield::K::ZERO);
        assert_eq!(wrap(value), value);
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
