//! Binary Merkle tree over SHA-256 with domain-separated leaf/node hashing.
//!
//! Framing (docs/core-contracts.md §mhash, binding):
//! - leaf(i, v)  = SHA-256(0x00 || u64_be(i) || v)
//! - node(l, r)  = SHA-256(0x01 || l || r)
//! - the root is computed level by level over leaves; a level with an odd
//!   number of nodes duplicates its last node before pairing.

use crate::sha2::sha256;

/// Stateless marker: every Merkle operation is a free function.
pub struct Merkle;

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

/// SHA-256(0x00 || u64_be(index) || value).
pub fn merkle_leaf(index: u64, value: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(1 + 8 + value.len());
    buf.push(LEAF_PREFIX);
    buf.extend_from_slice(&index.to_be_bytes());
    buf.extend_from_slice(value);
    sha256(&buf)
}

/// SHA-256(0x01 || l || r).
pub fn merkle_node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = NODE_PREFIX;
    buf[1..33].copy_from_slice(l);
    buf[33..65].copy_from_slice(r);
    sha256(&buf)
}

/// Build all levels bottom-up. Level 0 holds the leaf *digests*
/// `merkle_leaf(i, leaves[i])`; every level with an odd number of nodes
/// duplicates its last node before pairing; a single remaining node is the
/// root (so the root of one leaf is that leaf's digest).
fn levels(leaves: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
    assert!(!leaves.is_empty(), "merkle tree needs at least one leaf");
    let mut levels = Vec::new();
    let mut cur: Vec<[u8; 32]> = leaves
        .iter()
        .enumerate()
        .map(|(i, v)| merkle_leaf(i as u64, v))
        .collect();
    while cur.len() > 1 {
        if cur.len() % 2 == 1 {
            let last = *cur.last().unwrap();
            cur.push(last);
        }
        let mut next = Vec::with_capacity(cur.len() / 2);
        for pair in cur.chunks_exact(2) {
            next.push(merkle_node(&pair[0], &pair[1]));
        }
        levels.push(cur);
        cur = next;
    }
    levels.push(cur);
    levels
}

/// Root of the Merkle tree whose leaf i commits to value `leaves[i]`
/// (level 0 = `merkle_leaf(i, leaves[i])`, odd levels duplicate last).
/// Convention: the empty tree hashes to SHA-256("").
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return sha256(&[]);
    }
    let lv = levels(leaves);
    lv[lv.len() - 1][0]
}

/// Sibling path (bottom-up) for `index`.
pub fn merkle_open(leaves: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
    assert!(!leaves.is_empty(), "merkle tree needs at least one leaf");
    assert!(index < leaves.len(), "index out of range");
    let lv = levels(leaves);
    let mut path = Vec::with_capacity(lv.len() - 1);
    let mut idx = index;
    for level in &lv[..lv.len() - 1] {
        path.push(level[idx ^ 1]);
        idx >>= 1;
    }
    path
}

/// Verify `value` at `index` against `root` using sibling `path`.
pub fn merkle_verify(root: &[u8; 32], index: usize, value: &[u8], path: &[[u8; 32]]) -> bool {
    let mut cur = merkle_leaf(index as u64, value);
    for (depth, sib) in path.iter().enumerate() {
        if (index >> depth) & 1 == 0 {
            cur = merkle_node(&cur, sib);
        } else {
            cur = merkle_node(sib, &cur);
        }
    }
    cur == *root
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha2::tests::Rng;

    #[test]
    fn merkle_roundtrip_1_to_32_leaves_all_indices() {
        let mut rng = Rng::new(0xC0FFEE);
        for n in 1..=32usize {
            let leaves: Vec<[u8; 32]> = (0..n).map(|_| rng.bytes(32).try_into().unwrap()).collect();
            let root = merkle_root(&leaves);
            for i in 0..n {
                let path = merkle_open(&leaves, i);
                assert_eq!(path.len(), n.next_power_of_two().trailing_zeros() as usize);
                assert!(merkle_verify(&root, i, &leaves[i], &path), "n={n} i={i}");
            }
        }
    }

    #[test]
    fn merkle_two_leaf_root_expression() {
        let v0: [u8; 32] = core::array::from_fn(|i| i as u8);
        let v1: [u8; 32] = core::array::from_fn(|i| 200u8 + i as u8);
        let leaves = [v0, v1];
        let root = merkle_root(&leaves);
        assert_eq!(
            root,
            merkle_node(&merkle_leaf(0, &v0), &merkle_leaf(1, &v1))
        );
    }

    #[test]
    fn merkle_rejects_tampering() {
        let mut rng = Rng::new(0xBADF00D);
        for n in [2usize, 3, 5, 8, 17, 32] {
            let leaves: Vec<[u8; 32]> = (0..n).map(|_| rng.bytes(32).try_into().unwrap()).collect();
            let root = merkle_root(&leaves);
            for i in [0usize, n / 2, n - 1] {
                let good_path = merkle_open(&leaves, i);
                assert!(merkle_verify(&root, i, &leaves[i], &good_path));

                // flipped root
                let mut bad_root = root;
                bad_root[0] ^= 1;
                assert!(!merkle_verify(&bad_root, i, &leaves[i], &good_path));

                // flipped path element
                for d in 0..good_path.len() {
                    let mut bad_path = good_path.clone();
                    bad_path[d][0] ^= 1;
                    assert!(
                        !merkle_verify(&root, i, &leaves[i], &bad_path),
                        "n={n} i={i} d={d}"
                    );
                }

                // flipped value
                let mut bad_value = leaves[i];
                bad_value[31] ^= 0x80;
                assert!(!merkle_verify(&root, i, &bad_value, &good_path));

                // wrong index (same depth)
                let j = if i + 1 < n { i + 1 } else { i - 1 };
                assert!(!merkle_verify(&root, j, &leaves[i], &good_path));
                // swapped-in path from another index
                let other_path = merkle_open(&leaves, j);
                assert!(!merkle_verify(&root, i, &leaves[i], &other_path));
            }
        }
    }

    #[test]
    fn merkle_encoding_pins() {
        use crate::sha2::sha256;
        // leaf framing: SHA-256(0x00 || u64_be(i) || value)
        let mut buf = vec![0x00u8];
        buf.extend_from_slice(&7u64.to_be_bytes());
        buf.extend_from_slice(&[0xAB; 5]);
        assert_eq!(merkle_leaf(7, &[0xAB; 5]), sha256(&buf));
        // node framing: SHA-256(0x01 || l || r)
        let l = [1u8; 32];
        let r = [2u8; 32];
        let mut nbuf = vec![0x01u8];
        nbuf.extend_from_slice(&l);
        nbuf.extend_from_slice(&r);
        assert_eq!(merkle_node(&l, &r), sha256(&nbuf));
        // the leaf index participates
        assert_ne!(merkle_leaf(0, &[9u8; 32]), merkle_leaf(1, &[9u8; 32]));
    }

    #[test]
    fn merkle_rejects_wrong_path_lengths() {
        let leaves: Vec<[u8; 32]> = (0..8u64).map(|i| [i as u8; 32]).collect();
        let root = merkle_root(&leaves);
        let path = merkle_open(&leaves, 3);
        assert!(merkle_verify(&root, 3, &leaves[3], &path));
        assert!(!merkle_verify(&root, 3, &leaves[3], &path[..2]));
        assert!(!merkle_verify(&root, 3, &leaves[3], &path[..1]));
        let mut long = path.clone();
        long.push(merkle_node(&[3u8; 32], &[4u8; 32]));
        assert!(!merkle_verify(&root, 3, &leaves[3], &long));
    }

    #[test]
    fn merkle_4096_leaf_property() {
        // 2^12-leaf tree of pseudo-random leaves: 100 random indices verify;
        // every single-byte mutation of any path element in 20 sampled paths
        // rejects.
        let mut rng = Rng::new(0x5EED_4096);
        let n = 1usize << 12;
        let leaves: Vec<[u8; 32]> = (0..n).map(|_| rng.bytes(32).try_into().unwrap()).collect();
        let root = merkle_root(&leaves);

        let mut sampled = [0usize; 100];
        for slot in sampled.iter_mut() {
            *slot = (rng.next_u64() as usize) % n;
        }
        for &i in sampled.iter() {
            let path = merkle_open(&leaves, i);
            assert!(merkle_verify(&root, i, &leaves[i], &path), "index {i}");
        }

        for &i in sampled.iter().take(20) {
            let path = merkle_open(&leaves, i);
            for d in 0..path.len() {
                for b in 0..32usize {
                    for flip in [0x01u8, 0xFFu8] {
                        let mut bad = path.clone();
                        bad[d][b] ^= flip;
                        assert!(
                            !merkle_verify(&root, i, &leaves[i], &bad),
                            "index {i} depth {d} byte {b} flip {flip:#x}"
                        );
                    }
                }
            }
        }
    }
}
