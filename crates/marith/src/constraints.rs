//! Constraint id registry: every constraint row in s1/s2 carries a stable u32
//! id; this table maps id -> human name -> the identity it enforces. The gate
//! prints (id, name) on failure; core's Virtual Spartan consumes the same ids
//! for debug replay. Ids are DENSE per relation (s1: 1_000_000+, s2:
//! 2_000_000+ id space base) and must never be reused within a machine
//! version (the machine-config hash covers the serialized matrices).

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
        ConstraintRegistry { entries: Vec::new(), n_s1: 0, n_s2: 0 }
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
        self.entries
            .iter()
            .find(|e| e.id - (if e.id >= S2_ID_BASE { S2_ID_BASE } else { S1_ID_BASE }) == idx
                && (if id >= S2_ID_BASE { e.id >= S2_ID_BASE } else { e.id < S2_ID_BASE }))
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
