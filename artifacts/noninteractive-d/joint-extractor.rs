//! Conditional full-oracle witness reconstruction for evalarg::total.
//! This consumes immutable complete row oracles; it is NOT an extractor from
//! Merkle paths, a Fiat--Shamir transcript, or quantum oracle queries.
#[path = "../noninteractive-b/extractor.rs"]
mod native;

use mfield::{tower256::F256, K};
use mhash::merkle::{merkle_leaf, merkle_node};
use mpcs::{
    commit::LigeritoParams,
    evalarg::total::{terminal_params, Statement},
    mosaic::MosaicLayout,
};
use mpoly::{eq_table256, mle_eval256};

pub struct Recovered {
    pub originals: Vec<Vec<K>>,
    pub shared: Vec<F256>,
}

/// Compute the actual native row-Merkle root (without double-hashing leaves).
pub fn root_of_rows(rows: &[Vec<K>]) -> Option<[u8; 32]> {
    if rows.is_empty() || !rows.len().is_power_of_two() {
        return None;
    }
    let mut level: Vec<_> = rows
        .iter()
        .enumerate()
        .map(|(q, row)| {
            let bytes: Vec<_> = row.iter().flat_map(|x| x.canonical_bytes()).collect();
            merkle_leaf(q as u64, &bytes)
        })
        .collect();
    while level.len() > 1 {
        level = level
            .chunks_exact(2)
            .map(|p| merkle_node(&p[0], &p[1]))
            .collect();
    }
    Some(level[0])
}

fn recover(rows: &[Vec<K>], p: &LigeritoParams, root: &[u8; 32]) -> Option<Vec<K>> {
    p.validate().ok()?;
    let (mu, nu) = p.dims[0];
    let width = 1usize.checked_shl(nu)?;
    if rows.iter().any(|r| r.len() != width) || &root_of_rows(rows)? != root {
        return None;
    }
    let n = 1usize.checked_shl(mu.checked_add(p.log_inv_rate)?)?;
    let k = 1usize.checked_shl(mu)?;
    native::extract_table(rows, mu, p.log_inv_rate, p.basis, (n - k) / 2)
}

/// Recover the unique near messages and check the exact joint witness relation.
/// Caller supplies the same ordered verifier-owned statements used by verify.
/// The equality on shared subcubes is an explicit checked premise: acceptance
/// implies it only after the query/proximity and sumcheck argument is proved.
/// Values on unused shared subcubes are immaterial and need not be zero.
pub fn recover_joint(
    statements: &[Statement],
    originals: &[Vec<Vec<K>>],
    shared_root: &[u8; 32],
    shared_rows: &[Vec<K>],
) -> Option<Recovered> {
    let hp = terminal_params(statements).ok()?;
    if originals.len() != statements.len() {
        return None;
    }
    let split = recover(shared_rows, &hp, shared_root)?;
    if split.len() % 2 != 0 {
        return None;
    }
    let shared: Vec<_> = split
        .chunks_exact(2)
        .map(|p| F256 { lo: p[0], hi: p[1] })
        .collect();
    let lens: Vec<_> = statements
        .iter()
        .map(|s| s.params.dims[0].0 as usize)
        .collect();
    let log_h = shared.len().trailing_zeros() as usize;
    if !shared.len().is_power_of_two() {
        return None;
    }
    let layout = MosaicLayout::with_log_len(&lens, log_h).ok()?;
    let mut tables = Vec::new();
    for (i, (s, rows)) in statements.iter().zip(originals).enumerate() {
        let t = recover(rows, &s.params, &s.root)?;
        if mle_eval256(&t, &s.point) != s.value {
            return None;
        }
        let (mu, nu) = s.params.dims[0];
        let weights = eq_table256(&s.point[..nu as usize]);
        let start = layout.block_start(i);
        for b in 0..1usize << mu {
            let f = t[b * weights.len()..(b + 1) * weights.len()]
                .iter()
                .zip(&weights)
                .fold(F256::ZERO, |acc, (&a, &w)| acc + F256::from_k(a) * w);
            if shared[start + b] != f {
                return None;
            }
        }
        tables.push(t);
    }
    Some(Recovered {
        originals: tables,
        shared,
    })
}
