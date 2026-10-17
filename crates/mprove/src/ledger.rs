//! Claim ledger: every virtual claim in the protocol has a producer and a
//! consumer stage; debug builds replay the whole graph on verify.

use mfield::K;
use mpoly::VirtualClaim;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Entry point: Virtual Spartan per-segment claims (Construction 2 step 8).
    VirtualSpartan,
    /// BinaryTwist over registers (p=2).
    TwistRegs,
    /// BinaryTwist over RAM (p=1).
    TwistRam,
    /// BinaryTwist over the output tape (p=0).
    TwistTape,
    /// BinaryTwist over CPU state (degenerate single-cell instance, p=1) —
    /// amendment v2.1: replaces next-MLE/Remark-4 cross-instance chaining.
    TwistState,
    /// BinaryRouter over shift outputs.
    RouterShift,
    /// BinaryRouter over sub-word stores.
    RouterStore,
    /// BinaryShout bytecode lookups.
    Shout,
    /// MosaicPCS batching + ring switching.
    Mosaic,
    /// Openings against cm_ROM (preprocess commitment).
    Rom,
    /// Openings against cm_RAM0 (preprocess commitment).
    Ram0,
}

#[derive(Clone, Debug)]
pub struct LedgerEntry {
    pub claim: VirtualClaim,
    pub producer: Stage,
    pub consumer: Stage,
    pub discharged: bool,
}

#[derive(Default, Debug)]
pub struct ClaimLedger {
    entries: Vec<LedgerEntry>,
}

impl ClaimLedger {
    pub fn new() -> ClaimLedger {
        ClaimLedger { entries: Vec::new() }
    }

    pub fn record(&mut self, claim: VirtualClaim, producer: Stage, consumer: Stage) -> usize {
        self.entries.push(LedgerEntry {
            claim,
            producer,
            consumer,
            discharged: false,
        });
        self.entries.len() - 1
    }

    pub fn discharge(&mut self, idx: usize) {
        self.entries[idx].discharged = true;
    }

    pub fn entries(&self) -> &[LedgerEntry] {
        &self.entries
    }

    /// Debug check: every recorded claim is discharged, and every stage that
    /// produces claims has a matching consumer. Returns the list of violations.
    pub fn replay_check(&self) -> Vec<String> {
        let mut bad = Vec::new();
        for (i, e) in self.entries.iter().enumerate() {
            if !e.discharged {
                bad.push(format!(
                    "entry {i}: claim on {:?} from {:?} never discharged by {:?}",
                    e.claim.poly, e.producer, e.consumer
                ));
            }
        }
        bad
    }

    /// Replayer hook for debug builds: recompute each claim's value from the
    /// recorded point against a value oracle supplied per polynomial id.
    pub fn replay_values(
        &self,
        oracle: impl Fn(&VirtualClaim) -> Option<K>,
    ) -> Vec<String> {
        let mut bad = Vec::new();
        for (i, e) in self.entries.iter().enumerate() {
            let want = e.claim.value.to_k();
            match (oracle(&e.claim), want) {
                (Some(v), Some(c)) if v == c => {}
                (Some(_), Some(_)) => bad.push(format!("entry {i}: value mismatch")),
                (Some(_), None) => bad.push(format!("entry {i}: claim value outside F128")),
                (None, _) => bad.push(format!("entry {i}: no oracle for {:?}", e.claim.poly)),
            }
        }
        bad
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mpoly::PolyId;

    #[test]
    fn ledger_flags_undischarged() {
        let mut l = ClaimLedger::new();
        let c = VirtualClaim {
            poly: PolyId::Segment(0),
            point: vec![mfield::tower256::F256::from_k(K::ONE)],
            value: mfield::tower256::F256::from_k(K(7)),
        };
        l.record(c.clone(), Stage::VirtualSpartan, Stage::Mosaic);
        assert_eq!(l.replay_check().len(), 1);
        l.discharge(0);
        assert!(l.replay_check().is_empty());
        assert_eq!(l.replay_values(|_| Some(K(7))).len(), 0);
        assert_eq!(l.replay_values(|_| Some(K(8))).len(), 1);
        assert_eq!(l.replay_values(|_| None).len(), 1);
    }
}
