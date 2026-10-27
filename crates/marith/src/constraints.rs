//! Constraint id registry: every constraint row in s1/s2 carries a stable u32
//! id; `ConstraintRegistry::table()` renders the full id -> human name ->
//! identity listing (the machine-config hash covers the serialized matrices,
//! so ids never shift within a machine version). The gate prints (id, name)
//! on failure; core's Virtual Spartan consumes the same ids for debug replay.
//! Ids are DENSE per relation (s1: 1_000_000+, s2: 2_000_000+ base).
//!
//! # Family overview (s1, F2)
//!
//! | family | rows | identity |
//! |--------|------|----------|
//! | cin.bind | 1 | CIN = neg (sub-family/branch wiring) |
//! | adder.* | 4×64 | M1=A·B; MACT=c·(A⊕B); c'=M1⊕MACT; SUM=A⊕B⊕c |
//! | logic.and | 64 | ANDT = rs1v·RAW |
//! | opoh/condoh/suboh/ldkoh/ldsel/oh32/tapeoh/weo/rs2z | ~340 | eq-decode trees + gated roots |
//! | eq12/eq2z | 2×63 | eq(rs1v,rs2v), eq(rs2v,0) AND-trees |
//! | cmp.* | 4 | SGN; LT1; LT2; LT/LTU from COUT |
//! | load.selpt/window | 8×64+64 | byte-position mux into LSELB |
//! | load.kindpt/ldext | 7×64+64 | kind extension into LDEXT |
//! | sel.* | ~16 | out-mux selects |
//! | takp/takj/takb/taken.bind | ~10 | taken select + gates |
//! | ecall.* (kindz/kindeq/eoh/exit93/hlatch/offz/offlo/oh32/ohr/offp/ecin) | ~2300 | a7 decode + full input-read mux |
//! | rsel.* | 8 | selector b = rs2v[j] via hhi/hlo one-hots |
//! | jalr.* (jsel/jsela/jcomp/pcinc/dtgt1/jseq/inc/jpc/jpca) | ~130 | pc+1 chain, seq/dynamic/latch selects |
//! | ret.* | 32 | retired increment carries |
//! | tape.* | ~140 | LEN bind + len decode + byte mask |
//! | bind.* | ~12 | VALID/STORE_EN/WEFF/lowbits |
//! | state.* (v2.1) | 3a+99 | state_out transition (pc/halted/retired), state_in binds, inc.state = in⊕out |
//!
//! # Family overview (s2, K packed)
//!
//! bmux.t1/t2/raw/neg, amux.d1/a, pc.wdel, rd.weff, rsel.select,
//! store.old/src/wa/wa0, outmux.seleq×16, outmux.zero. [DIET#1] the
//! select-product families (load.selpt/kindpt, ecall.offp, tape.tapep,
//! outmux.selt, tape.bytes) are select-equality rows now — same row counts
//! per anchor, no product columns.

/// Base of the s1 (F2 relation) id space.
pub const S1_ID_BASE: u32 = 1_000_000;
/// Base of the s2 (K relation) id space.
pub const S2_ID_BASE: u32 = 2_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConstraintInfo {
    pub id: u32,
    pub name: &'static str,
    /// The identity enforced, in readable form (e.g. "carry[i+1] = maj(a,b,c)").
    pub identity: &'static str,
}

/// Dense registry built alongside the matrices; the builders register each
/// row exactly once. Ids are dense PER BASE (s1 / s2 id spaces tracked
/// independently).
#[derive(Clone, Debug, Default)]
pub struct ConstraintRegistry {
    entries: Vec<ConstraintInfo>,
    n_s1: u32,
    n_s2: u32,
}

impl ConstraintRegistry {
    pub fn new() -> Self {
        ConstraintRegistry {
            entries: Vec::new(),
            n_s1: 0,
            n_s2: 0,
        }
    }

    /// Register one constraint; returns its stable id (base + index within
    /// that base's id space).
    pub fn register(&mut self, base: u32, name: &'static str, identity: &'static str) -> u32 {
        let (id, next) = if base >= S2_ID_BASE {
            (S2_ID_BASE + self.n_s2, &mut self.n_s2)
        } else {
            (S1_ID_BASE + self.n_s1, &mut self.n_s1)
        };
        *next += 1;
        self.entries.push(ConstraintInfo { id, name, identity });
        id
    }

    pub fn info(&self, id: u32) -> Option<&ConstraintInfo> {
        let idx = if id >= S2_ID_BASE {
            id - S2_ID_BASE
        } else {
            id.checked_sub(S1_ID_BASE)?
        };
        self.entries.iter().find(|e| {
            e.id - (if e.id >= S2_ID_BASE {
                S2_ID_BASE
            } else {
                S1_ID_BASE
            }) == idx
                && (if id >= S2_ID_BASE {
                    e.id >= S2_ID_BASE
                } else {
                    e.id < S2_ID_BASE
                })
        })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &[ConstraintInfo] {
        &self.entries
    }

    /// Human-readable table (status pages, gate diagnostics).
    pub fn table(&self) -> String {
        let mut s = String::new();
        for e in &self.entries {
            s.push_str(&format!("{:>9}  {:<34} {}\n", e.id, e.name, e.identity));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_ids_and_lookup() {
        let mut r = ConstraintRegistry::new();
        let a = r.register(S1_ID_BASE, "test.adder.carry", "c' = maj(a,b,c)");
        let b = r.register(S1_ID_BASE, "test.eq", "eq = NOR(xors)");
        assert_eq!(a, S1_ID_BASE);
        assert_eq!(b, S1_ID_BASE + 1);
        assert_eq!(r.info(a).unwrap().name, "test.adder.carry");
        assert_eq!(r.info(b).unwrap().identity, "eq = NOR(xors)");
        assert_eq!(r.len(), 2);
        let s2id = r.register(S2_ID_BASE, "test.select", "Σβ y = c·Σβ x");
        assert_eq!(s2id, S2_ID_BASE);
        assert_eq!(r.info(s2id).unwrap().name, "test.select");
        assert!(r.info(9_999_999).is_none());
    }
}
