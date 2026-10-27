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

/// [commit-residue multi-buffer] FOUR independent `merkle_leaf` streams
/// (one per (index, value) pair) interleaved through the multi-buffer
/// SHA-NI compression — the leaf wave of the encode path, where every
/// row has the SAME length (the codeword row width), so all four
/// streams are block-aligned together. Digests identical to four
/// `merkle_leaf` calls (pinned by `merkle_leaf_x4_matches_merkle_leaf`).
pub fn merkle_leaf_x4(index: [u64; 4], values: [&[u8]; 4]) -> [[u8; 32]; 4] {
    let len = values[0].len();
    assert!(
        values.iter().all(|v| v.len() == len),
        "merkle_leaf_x4 needs equal-length rows (the encode leaf wave shape)"
    );
    // Padded stream per leaf: 9-byte prefix || value || 0x80 || zeros ||
    // be64 bit length — assembled block-by-block with slice copies (the
    // per-block layout is identical across streams, only the bytes
    // differ).
    let total = 9 + len;
    let nblocks = (total + 9 + 63) / 64;
    let bits = (total as u64) * 8;
    let mut h = [
        crate::sha2::SHA256_IV,
        crate::sha2::SHA256_IV,
        crate::sha2::SHA256_IV,
        crate::sha2::SHA256_IV,
    ];
    let mut blocks;
    for t in 0..nblocks {
        // Fresh zeroed blocks per compression (padding regions must not
        // carry the previous block's bytes).
        blocks = [[0u8; 64]; 4];
        let lo = t * 64;
        for i in 0..4 {
            let blk = &mut blocks[i];
            // 9-byte prefix (0x00 || be64 index) — only block 0 reaches it
            if lo < 9 {
                blk[0] = LEAF_PREFIX;
                blk[1..9].copy_from_slice(&index[i].to_be_bytes());
            }
            // value bytes: stream range [max(lo,9), min(lo+64, 9+len))
            let v_lo = lo.saturating_sub(9);
            let v_hi = (lo + 64).saturating_sub(9).min(len);
            if v_hi > v_lo {
                let dst0 = (v_lo + 9) - lo;
                blk[dst0..dst0 + (v_hi - v_lo)].copy_from_slice(&values[i][v_lo..v_hi]);
            }
            // 0x80 terminator at stream position `total`
            if (lo..lo + 64).contains(&total) {
                blk[total - lo] = 0x80;
            }
            // be64 bit length in the FINAL block's last 8 bytes (never
            // overlaps the terminator: total%64 in [56,64) forces an
            // extra block, so on the final block total%64 < 56)
            if t == nblocks - 1 {
                blk[56..].copy_from_slice(&bits.to_be_bytes());
            }
        }
        crate::shani::compress256_x4(&mut h, &blocks);
    }
    let mut out = [[0u8; 32]; 4];
    for (i, hh) in h.iter().enumerate() {
        for (w, word) in hh.iter().enumerate() {
            out[i][4 * w..4 * w + 4].copy_from_slice(&word.to_be_bytes());
        }
    }
    out
}

/// [commit-residue multi-buffer] FOUR independent `merkle_node` streams
/// interleaved: per node the 65-byte framed message is exactly two 64B
/// blocks, so the wave is 2 x `compress256_x4`. Digests identical to
/// four `merkle_node` calls (pinned by `merkle_node_x4_matches_
/// merkle_node`).
pub fn merkle_node_x4(l: [&[u8; 32]; 4], r: [&[u8; 32]; 4]) -> [[u8; 32]; 4] {
    let mut h = [
        crate::sha2::SHA256_IV,
        crate::sha2::SHA256_IV,
        crate::sha2::SHA256_IV,
        crate::sha2::SHA256_IV,
    ];
    // Block 0: 0x01 || l || r[..31]
    let mut blocks = [[0u8; 64]; 4];
    for i in 0..4 {
        blocks[i][0] = NODE_PREFIX;
        blocks[i][1..33].copy_from_slice(l[i]);
        blocks[i][33..].copy_from_slice(&r[i][..31]);
    }
    crate::shani::compress256_x4(&mut h, &blocks);
    // Block 1: r[31..32] || 0x80 || zeros || be64(65*8 bits)
    let mut blocks = [[0u8; 64]; 4];
    for i in 0..4 {
        blocks[i][0] = r[i][31];
        blocks[i][1] = 0x80;
        blocks[i][56..].copy_from_slice(&(65u64 * 8).to_be_bytes());
    }
    crate::shani::compress256_x4(&mut h, &blocks);
    let mut out = [[0u8; 32]; 4];
    for (i, hh) in h.iter().enumerate() {
        for (w, word) in hh.iter().enumerate() {
            out[i][4 * w..4 * w + 4].copy_from_slice(&word.to_be_bytes());
        }
    }
    out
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

    /// [commit-residue multi-buffer] The interleaved 4-stream leaf wave
    /// equals four sequential `merkle_leaf` calls, at the encode's row
    /// widths (multiples of 64 incl. 0-length edge) and awkward lengths
    /// (tail pads, 55/56-byte boundaries), for distinct and equal
    /// indices.
    #[test]
    fn merkle_leaf_x4_matches_merkle_leaf() {
        let mut rng = Rng::new(0x4C1F_2026);
        for len in [0usize, 1, 55, 56, 64, 65, 1024, 1029] {
            for _case in 0..8 {
                let vals: Vec<Vec<u8>> = (0..4).map(|_| rng.bytes(len)).collect();
                let idx = [
                    rng.next_u64(),
                    rng.next_u64(),
                    rng.next_u64(),
                    rng.next_u64(),
                ];
                let got = merkle_leaf_x4(idx, [&vals[0], &vals[1], &vals[2], &vals[3]]);
                for i in 0..4 {
                    assert_eq!(got[i], merkle_leaf(idx[i], &vals[i]), "len={len} i={i}");
                }
            }
        }
    }

    /// [commit-residue multi-buffer] The interleaved 4-stream node wave
    /// equals four sequential `merkle_node` calls.
    #[test]
    fn merkle_node_x4_matches_merkle_node() {
        let mut rng = Rng::new(0x4C1F_2027);
        for _case in 0..64 {
            let mut mk = || -> [u8; 32] {
                let mut v = vec![0u8; 32];
                for b in v.iter_mut() {
                    *b = (rng.next_u64() >> 32) as u8;
                }
                v.try_into().unwrap()
            };
            let l = [mk(), mk(), mk(), mk()];
            let r = [mk(), mk(), mk(), mk()];
            let got = merkle_node_x4([&l[0], &l[1], &l[2], &l[3]], [&r[0], &r[1], &r[2], &r[3]]);
            for i in 0..4 {
                assert_eq!(got[i], merkle_node(&l[i], &r[i]), "case={_case} i={i}");
            }
        }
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
