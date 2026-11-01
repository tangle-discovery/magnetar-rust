//! Exact direct openings for static codewords that the canonical query regime
//! already reveals in full. No independent evaluation argument is constructed.
//!
//! ALL codeword rows are sent, in canonical index order. The verifier recovers
//! systematic source rows, re-encodes with the shared commitment implementation,
//! checks every row and the VK root, then evaluates each bit-table claim exactly.
//! The outer protocol owns root/claim binding and transcript placement; it must
//! version its domain when integrating this optional construction.
use mfield::{tower256::F256, K};
use mpcs::{
    commit::{commit, LigeritoParams},
    params::{params_for_log_len_lagrange, MAX_LOG_LEN},
};

const MAGIC: &[u8; 8] = b"MSTCD001";

#[path = "static_consumer.rs"]
pub mod consumer;

pub struct DirectStaticOpening {
    codeword: Vec<u8>,
}

/// Validated immutable static data. Construction checks the entire codeword and
/// key root once; all later claims use this table without another commitment.
pub struct PreparedDirectOracle {
    packed_log: u32,
    bits: Vec<K>,
}

impl PreparedDirectOracle {
    pub fn verify_claims(&self, claims: &[(Vec<F256>, F256)]) -> bool {
        let log_bits = self.packed_log as usize + 7;
        !claims.is_empty()
            && claims.iter().all(|(point, value)| {
                if point.len() > log_bits {
                    return false;
                }
                let mut full = point.clone();
                full.resize(log_bits, F256::ZERO);
                mpoly::mle_eval256(&self.bits, &full) == *value
            })
    }
}

fn geometry(packed_log: u32) -> Option<(LigeritoParams, usize, usize)> {
    if !(6..=MAX_LOG_LEN).contains(&packed_log) {
        return None;
    }
    let params = params_for_log_len_lagrange(packed_log);
    let (mu, nu) = params.dims[0];
    let rows = 1usize.checked_shl(mu + params.log_inv_rate)?;
    // Fully opened regimes only. This is never a reduced proximity query count.
    if params.queries < rows {
        return None;
    }
    let row_bytes = 1usize.checked_shl(nu)?.checked_mul(16)?;
    Some((params, rows, row_bytes))
}

/// Prover-side exact disclosure of all codeword rows for a public static table.
pub fn open(table: &[K], packed_log: u32) -> Option<DirectStaticOpening> {
    let (params, rows, row_bytes) = geometry(packed_log)?;
    if table.len() != 1usize.checked_shl(packed_log)? {
        return None;
    }
    let (_, matrix) = commit(table, &params);
    let mut codeword = Vec::with_capacity(rows.checked_mul(row_bytes)?);
    for q in 0..rows {
        codeword.extend_from_slice(&matrix.row_bytes(q));
    }
    Some(DirectStaticOpening { codeword })
}

impl DirectStaticOpening {
    pub fn to_bytes(&self, packed_log: u32) -> Option<Vec<u8>> {
        let (_, rows, width) = geometry(packed_log)?;
        if self.codeword.len() != rows.checked_mul(width)? {
            return None;
        }
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&self.codeword);
        Some(bytes)
    }

    pub fn from_bytes(bytes: &[u8], packed_log: u32) -> Option<Self> {
        let (_, rows, width) = geometry(packed_log)?;
        if bytes.len() != 8usize.checked_add(rows.checked_mul(width)?)? || bytes.get(..8)? != MAGIC
        {
            return None;
        }
        Some(Self {
            codeword: bytes[8..].to_vec(),
        })
    }
}

/// Verify full-codeword membership and every requested consumer bit evaluation.
/// Public claim points shorter than the committed bit cube use the inherited
/// high-coordinate zero extension. No batches, random checks, or sumchecks.
pub fn prepare(
    root: &[u8; 32],
    packed_log: u32,
    proof: &DirectStaticOpening,
) -> Option<PreparedDirectOracle> {
    let Some((params, rows, width)) = geometry(packed_log) else {
        return None;
    };
    if proof.codeword.len() != rows * width {
        return None;
    }
    // Subspace-Lagrange encoding is systematic at its first 2^mu rows.
    // Re-encoding and checking every byte makes that convention executable.
    let source_len = (1usize << packed_log) * 16;
    let table: Vec<K> = proof.codeword[..source_len]
        .chunks_exact(16)
        .map(|x| K::from_canonical_bytes(x.try_into().unwrap()))
        .collect();
    let (expected_root, matrix) = commit(&table, &params);
    if &expected_root != root {
        return None;
    }
    for q in 0..rows {
        if matrix.row_bytes(q) != proof.codeword[q * width..(q + 1) * width] {
            return None;
        }
    }
    let bits: Vec<K> = mpcs::ringswitch::unpack_bits(&table)
        .into_iter()
        .map(|b| K(b as u128))
        .collect();
    Some(PreparedDirectOracle { packed_log, bits })
}

/// Compatibility consumer: new C3 seams should retain `prepare`'s result and
/// call verify_claims only after the complete later inventory is known.
pub fn verify(
    root: &[u8; 32],
    packed_log: u32,
    claims: &[(Vec<F256>, F256)],
    proof: &DirectStaticOpening,
) -> bool {
    prepare(root, packed_log, proof).is_some_and(|p| p.verify_claims(claims))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonconstant_systematic_codewords_reject_duplicate_and_reordered_rows() {
        // n=8 has mu=0: all its encoded rows are literally equal, so swapping
        // them is a no-op. n=9,10 exercise actual changed row order/content.
        for n in 9..=10 {
            let (_, _, width) = geometry(n).expect("canonical fully opened regime");
            let table: Vec<K> = (0..1usize << n)
                .map(|j| K((j as u128 + 37).wrapping_mul(0x9e3779b97f4a7c15)))
                .collect();
            let params = params_for_log_len_lagrange(n);
            let (root, _) = commit(&table, &params);
            let bits: Vec<K> = mpcs::ringswitch::unpack_bits(&table)
                .into_iter()
                .map(|b| K(b as u128))
                .collect();
            let point = vec![F256::from_k(K(41)); n as usize + 7];
            let claims = vec![(point.clone(), mpoly::mle_eval256(&bits, &point))];
            let wire = open(&table, n).unwrap().to_bytes(n).unwrap();
            assert_ne!(&wire[8..8 + width], &wire[8 + width..8 + 2 * width]);
            assert!(verify(
                &root,
                n,
                &claims,
                &DirectStaticOpening::from_bytes(&wire, n).unwrap()
            ));
            let mut bad = wire.clone();
            bad[8 + width..8 + 2 * width].copy_from_slice(&wire[8..8 + width]);
            assert!(!verify(
                &root,
                n,
                &claims,
                &DirectStaticOpening::from_bytes(&bad, n).unwrap()
            ));
            bad = wire.clone();
            bad[8..8 + width].copy_from_slice(&wire[8 + width..8 + 2 * width]);
            bad[8 + width..8 + 2 * width].copy_from_slice(&wire[8..8 + width]);
            assert!(!verify(
                &root,
                n,
                &claims,
                &DirectStaticOpening::from_bytes(&bad, n).unwrap()
            ));
        }
    }

    #[test]
    fn native_preprocessed_static_consumers_and_malformed_rejections() {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../guests/fibonacci.elf"),
        )
        .unwrap();
        let program = mvm::elf::load(&bytes).unwrap();
        let pp = crate::preprocess::preprocess(&program).unwrap();
        for (table, root) in [
            (&pp.rom_table, pp.vk.cm_rom),
            (&pp.ram_table, pp.vk.cm_ram0),
        ] {
            let n = table.len().trailing_zeros();
            let bits: Vec<K> = mpcs::ringswitch::unpack_bits(table)
                .into_iter()
                .map(|b| K(b as u128))
                .collect();
            let point: Vec<F256> = (0..n + 7)
                .map(|j| F256 {
                    lo: K(j as u128 + 5),
                    hi: K(j as u128 + 13),
                })
                .collect();
            let mut short = point[..point.len() - 2].to_vec();
            short.resize(point.len(), F256::ZERO);
            let claims = vec![
                (point.clone(), mpoly::mle_eval256(&bits, &point)),
                (
                    short[..short.len() - 2].to_vec(),
                    mpoly::mle_eval256(&bits, &short),
                ),
            ];
            let proof = open(table, n).unwrap();
            let wire = proof.to_bytes(n).unwrap();
            let restored = DirectStaticOpening::from_bytes(&wire, n).unwrap();
            assert_eq!(wire, restored.to_bytes(n).unwrap());
            assert!(verify(&root, n, &claims, &restored));
            let mut wrong_root = root;
            wrong_root[0] ^= 1;
            assert!(!verify(&wrong_root, n, &claims, &restored));
            let mut wrong = claims.clone();
            wrong[0].1 = wrong[0].1.add(F256::ONE);
            assert!(!verify(&root, n, &wrong, &restored));
            wrong = claims.clone();
            wrong[0].0.push(F256::ZERO);
            assert!(!verify(&root, n, &wrong, &restored));
            assert!(!verify(&root, n, &[], &restored));
            let mut bad = wire.clone();
            bad[8] ^= 1;
            assert!(!verify(
                &root,
                n,
                &claims,
                &DirectStaticOpening::from_bytes(&bad, n).unwrap()
            ));
            bad = wire.clone();
            let last = bad.len() - 1;
            bad[last] ^= 1;
            assert!(!verify(
                &root,
                n,
                &claims,
                &DirectStaticOpening::from_bytes(&bad, n).unwrap()
            ));
            // Duplicate and out-of-order codeword rows cannot preserve the root.
            let (_, _, width) = geometry(n).unwrap();
            bad = wire.clone();
            bad[8 + width..8 + 2 * width].copy_from_slice(&wire[8..8 + width]);
            // At mu=0 all RS rows are literally equal: duplicate row values
            // already ARE the unique canonical codeword, so use a changed row.
            bad[8 + width] ^= 1;
            assert!(!verify(
                &root,
                n,
                &claims,
                &DirectStaticOpening::from_bytes(&bad, n).unwrap()
            ));
            bad = wire.clone();
            bad.push(0);
            assert!(DirectStaticOpening::from_bytes(&bad, n).is_none());
            assert!(DirectStaticOpening::from_bytes(&wire[..wire.len() - 1], n).is_none());
            println!(
                "DIRECT_STATIC_PASS packed_log={n} codeword={} metadata=8 total={}",
                wire.len() - 8,
                wire.len()
            );
        }
        assert!(geometry(20).is_none()); // partial oracle stays in the joint PCS
    }
}
