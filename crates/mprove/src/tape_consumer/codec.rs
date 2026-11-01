//! Local proof codec only. C3 activation/versioning remains root-owned.
use super::*;

const MAGIC: &[u8; 8] = b"TPC12801";

fn counts(a_rom: u32, log_t: u32) -> Result<(usize, usize), String> {
    let layout = validate_shape(a_rom, log_t)?;
    let (a, b) = relations::templates(&Cols::new(layout), &[0; 32]);
    let count = |terms: Vec<Term>| {
        terms
            .iter()
            .flat_map(|t| t.atoms.iter().map(|a| a.column))
            .collect::<BTreeSet<_>>()
            .len()
    };
    Ok((count(a), count(b)))
}

fn validate(p: &CycleProof, n: usize, degree: usize, evaluations: usize) -> Result<(), String> {
    if p.rounds.len() != n
        || p.rounds.iter().any(|r| r.len() != degree + 1)
        || p.evaluations.len() != evaluations
    {
        return Err("Tape128 local codec exact shape".into());
    }
    Ok(())
}

impl TapeConsumerProof {
    pub fn to_bytes(&self, a_rom: u32, log_t: u32) -> Result<Vec<u8>, String> {
        let (a, b) = counts(a_rom, log_t)?;
        validate(&self.tape, log_t as usize, 3, a)?;
        validate(&self.semantics, log_t as usize, 7, b)?;
        let mut bytes = MAGIC.to_vec();
        bytes.extend(a_rom.to_le_bytes());
        bytes.extend(log_t.to_le_bytes());
        for proof in [&self.tape, &self.semantics] {
            for &v in proof.rounds.iter().flatten().chain(&proof.evaluations) {
                bytes.extend(v.canonical_bytes());
            }
        }
        Ok(bytes)
    }

    /// Counts and degrees are derived from the verifier's shape. No proof
    /// length controls allocation; every32 bytes is a canonical F256 value.
    pub fn from_bytes(bytes: &[u8], a_rom: u32, log_t: u32) -> Result<Self, String> {
        let (a, b) = counts(a_rom, log_t)?;
        let expected = 16 + 32 * (12 * log_t as usize + a + b);
        if bytes.len() != expected
            || &bytes[..8] != MAGIC
            || bytes[8..12] != a_rom.to_le_bytes()
            || bytes[12..16] != log_t.to_le_bytes()
        {
            return Err("Tape128 local codec version/shape/length".into());
        }
        let mut fields = bytes[16..]
            .chunks_exact(32)
            .map(|v| F256::from_canonical_bytes(v.try_into().expect("exact F256 chunk")));
        let mut read = |degree: usize, evaluations: usize| CycleProof {
            rounds: (0..log_t)
                .map(|_| (0..=degree).map(|_| fields.next().unwrap()).collect())
                .collect(),
            evaluations: (0..evaluations).map(|_| fields.next().unwrap()).collect(),
        };
        Ok(Self {
            tape: read(3, a),
            semantics: read(7, b),
        })
    }
}
