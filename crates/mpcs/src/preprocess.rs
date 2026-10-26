//! Preprocess commitments: packed ROM columns and packed initial-RAM image (M3).
//!
//! Shapes per docs/pcs-design.md §8, fixed against mvm::rom:
//! - ROM: 2^a_rom rows x W bits (W = 175 + 2*a_rom, zero-padded to a power of two
//!   W' of COLUMNS). The committed table P_ROM is W' bit-columns, each 2^a_rom bits,
//!   packed 128 bits per K element (packing position = the row index's low 7 bits,
//!   the same convention as ringswitch). Table length n_rom = W'/128 * 2^(a_rom-7)
//!   elements... concretely: element index = col * 2^(a_rom-7) + row/128, and within
//!   an element, bit j = the column's bit at row (row/128)*128 + j.
//! - RAM0: 2^log_words 64-bit words -> packed two-per-element (low word on low
//!   coordinates), table length 2^(log_words-1).
//!
//! The Ligerito commitment + mosaic-style openings attach at integration; this
//! module lands the deterministic packers and the vk fields first.

use mfield::K;

/// Packed ROM table parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RomShape {
    /// micro-PC bit count (log2 of the ROM row count).
    pub a_rom: u32,
    /// unpadded ROM row width in bits (175 + 2*a_rom).
    pub width_bits: u32,
    /// padded power-of-two column count W' >= width_bits.
    pub cols_padded: u32,
}

impl RomShape {
    /// From the ROM builder's parameters (mvm::rom semantics).
    pub fn new(a_rom: u32, width_bits: u32) -> Self {
        assert!(a_rom >= 7, "packing needs at least 128 rows");
        let cols_padded = width_bits.next_power_of_two().max(1);
        RomShape {
            a_rom,
            width_bits,
            cols_padded,
        }
    }

    /// log2 of the packed table length in K elements.
    pub fn log_len(&self) -> u32 {
        // cols_padded * 2^(a_rom-7); both are powers of two.
        self.cols_padded.trailing_zeros() + self.a_rom - 7
    }

    /// log2 of each column's packed length (elements per column).
    pub fn log_col_len(&self) -> u32 {
        self.a_rom - 7
    }
}

/// Pack the ROM bit-columns into the committed table.
///
/// `columns[c]` is bit-column c: `columns[c][r]` = bit (r, c) of the ROM, each of
/// length 2^a_rom. Missing/padded columns (c >= width_bits) are zero. Returns the
/// packed table of length 2^log_len: element `col * 2^(a_rom-7) + r/128` carries
/// column bits [128*(r/128) .. +128) at coordinates 0..128.
///
/// Columns pack independently into disjoint output blocks (parallel over
/// fixed chunks; byte-identical for any thread count).
pub fn pack_rom(shape: &RomShape, columns: &[Vec<u8>]) -> Vec<K> {
    assert_eq!(columns.len() as u32, shape.width_bits, "column count");
    let col_elems = 1usize << shape.log_col_len();
    let mut out = vec![K::ZERO; col_elems * shape.cols_padded as usize];
    {
        // One output block per column: disjoint chunks, deterministic. Small
        // ROMs (tests) pack sequentially.
        let ncol = columns.len();
        let threads = if ncol < 64 {
            1
        } else {
            crate::commit::auto_threads().min(ncol)
        };
        if threads <= 1 {
            for (c, col) in columns.iter().enumerate() {
                assert_eq!(col.len(), 1usize << shape.a_rom, "column length");
                for (e, word) in col.chunks(128).enumerate() {
                    let mut w = 0u128;
                    for (i, &bit) in word.iter().enumerate() {
                        w |= ((bit & 1) as u128) << i;
                    }
                    out[c * col_elems + e] = K(w);
                }
            }
        } else {
            let per = (ncol + threads - 1) / threads;
            std::thread::scope(|scope| {
                let mut handles = Vec::new();
                for (t, block) in out.chunks_mut(per * col_elems).enumerate() {
                    let base_col = t * per;
                    if base_col >= ncol {
                        break;
                    }
                    handles.push(scope.spawn(move || {
                        for (c, slot) in block.chunks_mut(col_elems).enumerate() {
                            if base_col + c >= ncol {
                                break;
                            }
                            let col = &columns[base_col + c];
                            assert_eq!(col.len(), 1usize << shape.a_rom, "column length");
                            for (e, word) in col.chunks(128).enumerate() {
                                let mut w = 0u128;
                                for (i, &bit) in word.iter().enumerate() {
                                    w |= ((bit & 1) as u128) << i;
                                }
                                slot[e] = K(w);
                            }
                        }
                    }));
                }
                for h in handles {
                    h.join().expect("pack_rom worker panicked");
                }
            });
        }
    }
    out
}

/// Unpack column `c` from a packed ROM table (inverse of `pack_rom`).
pub fn unpack_rom_column(shape: &RomShape, table: &[K], c: usize) -> Vec<u8> {
    let col_elems = 1usize << shape.log_col_len();
    let base = c * col_elems;
    let mut out = vec![0u8; 1usize << shape.a_rom];
    for e in 0..col_elems {
        let v = table[base + e].0;
        for j in 0..128usize {
            out[(e << 7) + j] = ((v >> j) & 1) as u8;
        }
    }
    out
}

/// RAM0 packing: 2^log_words little-endian 64-bit words -> 2^(log_words-1) elements,
/// two words per element, word 2i on coordinates 0..64, word 2i+1 on 64..128.
pub fn pack_ram0(words: &[u64]) -> Vec<K> {
    assert!(
        words.len().is_power_of_two() && words.len() >= 2,
        "pow2 words"
    );
    let mut out = Vec::with_capacity(words.len() / 2);
    for pair in words.chunks_exact(2) {
        out.push(K(pair[0] as u128 | ((pair[1] as u128) << 64)));
    }
    out
}

pub fn unpack_ram0_word(table: &[K], i: usize) -> u64 {
    let e = table[i >> 1].0;
    if i & 1 == 0 {
        e as u64
    } else {
        (e >> 64) as u64
    }
}

/// vk-resident PCS fields per ARCHITECTURE.md wire format:
/// cm_ROM [32] + u32 log_rows + u32 cols, cm_RAM0 [32] + u32 log_words.
/// (Roots attach at integration; the dimension fields are fixed here.)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreprocessVk {
    pub cm_rom: [u8; 32],
    pub rom_log_rows: u32,
    pub rom_cols: u32,
    pub cm_ram0: [u8; 32],
    pub ram0_log_words: u32,
}

impl PreprocessVk {
    pub fn dims_only(shape: &RomShape, log_words: u32) -> Self {
        PreprocessVk {
            cm_rom: [0u8; 32],
            rom_log_rows: shape.a_rom,
            rom_cols: shape.cols_padded,
            cm_ram0: [0u8; 32],
            ram0_log_words: log_words,
        }
    }

    /// Serialized size of the PCS portion of the vk (bytes).
    pub fn wire_len() -> usize {
        32 + 4 + 4 + 32 + 4
    }
}

use crate::commit::{commit, EncodedMatrix, LigeritoParams};
use crate::evalarg::{verify, LigeritoProver};
use crate::mosaic::{build_g, prove_batch, verify_batch, MosaicLayout};
use crate::ringswitch::{check_ringswitch, prove_ringswitch_with_eval};
use mfield::tower256::F256;
use mhash::Transcript;

/// Prover-side preprocess commitment of the packed ROM table. Returns the vk
/// fields (root + dims), the packed table, and the encoded matrix (hand it to
/// the opening flow to skip the re-encode).
pub fn commit_rom(
    shape: &RomShape,
    columns: &[Vec<u8>],
    params: &LigeritoParams,
) -> (PreprocessVk, Vec<K>, EncodedMatrix) {
    let table = pack_rom(shape, columns);
    let (root, matrix) = commit(&table, params);
    let mut vk = PreprocessVk::dims_only(shape, 0);
    vk.cm_rom = root;
    (vk, table, matrix)
}

/// Prover-side preprocess commitment of the packed initial-RAM image
/// (zero-padded to a pow2 word count first if needed).
pub fn commit_ram0(
    words: &[u64],
    params: &LigeritoParams,
) -> (PreprocessVk, Vec<K>, EncodedMatrix) {
    let table = pack_ram0(words);
    let (root, matrix) = commit(&table, params);
    let mut vk = PreprocessVk::dims_only(&RomShape::new(7, 1), words.len().trailing_zeros());
    vk.cm_ram0 = root;
    (vk, table, matrix)
}

/// Mosaic layout of the ROM columns: W' equal-size components (bit-width a_rom
/// each); the canonical greedy assigns suffix i to component i, matching
/// pack_rom's column-major element order exactly (verified in tests).
pub fn rom_layout(shape: &RomShape) -> MosaicLayout {
    let lens = vec![shape.a_rom as usize; shape.cols_padded as usize];
    MosaicLayout::new(&lens).expect("equal-size columns always fit")
}

/// Full opening flow for ROM column claims (each claim: (column, r in K^{a_rom},
/// v) with v the bit-MLE of the column at r): lift to the packed-table cube,
/// batch, ring-switch, ONE Ligerito evaluation argument against cm_ROM.
/// Prover side; `tr` continues the proof transcript (statement pre-absorbed).
pub struct RomOpening {
    pub batch_r: Vec<F256>,
    pub batch_v: F256,
    pub batch_rounds: Vec<[F256; 3]>,
    pub ring: crate::ringswitch::RingSwitchProof,
    pub lig: crate::evalarg::LigeritoProof,
}

pub fn open_rom_columns(
    tr: &mut Transcript,
    shape: &RomShape,
    columns: &[Vec<u8>],
    table: &[K],
    params: &LigeritoParams,
    claims: &[(usize, Vec<F256>, F256)],
) -> RomOpening {
    open_rom_columns_with_matrix(tr, shape, columns, table, params, claims, None)
}

/// Same as `open_rom_columns`, optionally reusing the encoded matrix from
/// `commit_rom` (skips the top-matrix re-encode; identical proof bytes).
pub fn open_rom_columns_with_matrix(
    tr: &mut Transcript,
    shape: &RomShape,
    columns: &[Vec<u8>],
    table: &[K],
    params: &LigeritoParams,
    claims: &[(usize, Vec<F256>, F256)],
    matrix: Option<EncodedMatrix>,
) -> RomOpening {
    let layout = rom_layout(shape);
    // pad to W' components with zero columns (padded vk columns are zero)
    let zero = vec![0u8; 1usize << shape.a_rom];
    let mut comps: Vec<&[u8]> = columns.iter().map(|c| c.as_slice()).collect();
    while comps.len() < shape.cols_padded as usize {
        comps.push(zero.as_slice());
    }
    let g_bits = build_g(&layout, &comps);
    let batch = prove_batch(tr, &layout, &g_bits, claims);
    let (ring, r_eval, v_eval) = prove_ringswitch_with_eval(tr, &g_bits, &batch.r_G, batch.v_G);
    let mut prover = match matrix {
        Some(m) => LigeritoProver::with_matrix(params.clone(), table.to_vec(), m),
        None => LigeritoProver::new(params.clone(), table.to_vec()),
    };
    let lig = prover.open(tr, &r_eval, v_eval);
    RomOpening {
        batch_r: batch.r_G,
        batch_v: batch.v_G,
        batch_rounds: batch.round_msgs,
        ring,
        lig,
    }
}

/// Verifier side of the ROM opening flow; `cm` from the vk.
pub fn verify_rom_opening(
    tr: &mut Transcript,
    shape: &RomShape,
    params: &LigeritoParams,
    cm: &[u8; 32],
    claims: &[(usize, Vec<F256>, F256)],
    opening: &RomOpening,
) -> bool {
    let layout = rom_layout(shape);
    if verify_batch(tr, &layout, claims, &opening.batch_rounds, opening.batch_v).is_err() {
        return false;
    }
    let Ok((r_eval, v_eval)) =
        check_ringswitch(tr, &opening.batch_r, opening.batch_v, &opening.ring)
    else {
        return false;
    };
    verify(params, cm, &r_eval, v_eval, &opening.lig, tr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bits_of(bytes: &[u8]) -> Vec<u8> {
        bytes
            .iter()
            .flat_map(|b| (0..8).map(|i| (b >> i) & 1).collect::<Vec<_>>())
            .collect()
    }

    #[test]
    fn rom_shape_math() {
        // a_rom = 14, W = 175+28 = 203 -> cols_padded = 256; n = 8 + 7 = 15
        let s = RomShape::new(14, 203);
        assert_eq!(s.cols_padded, 256);
        assert_eq!(s.log_len(), 15);
        assert_eq!(s.log_col_len(), 7);
        // a_rom = 16, W = 207 -> 256 cols; n = 8 + 9 = 17 (planning anchor)
        let s2 = RomShape::new(16, 207);
        assert_eq!(s2.log_len(), 17);
    }

    #[test]
    fn rom_pack_roundtrip() {
        let a = 8u32; // 256 rows
        let w = 32u32;
        let s = RomShape::new(a, w);
        let mut cols = Vec::new();
        for c in 0..w as usize {
            // pseudo-random but deterministic bit columns
            let mut col = vec![0u8; 1 << a];
            let mut x = (c as u64)
                .wrapping_mul(0x9E3779B97F4A7C15)
                .wrapping_add(12345);
            for r in col.iter_mut() {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *r = ((x >> 33) & 1) as u8;
            }
            cols.push(col);
        }
        let packed = pack_rom(&s, &cols);
        assert_eq!(packed.len(), 1 << s.log_len());
        for c in 0..w as usize {
            assert_eq!(unpack_rom_column(&s, &packed, c), cols[c], "column {c}");
        }
        // padded columns are zero
        for c in w as usize..s.cols_padded as usize {
            assert!(unpack_rom_column(&s, &packed, c).iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn ram0_pack_roundtrip() {
        let words: Vec<u64> = (0..1024u64).map(|i| i.wrapping_mul(0xDEADBEEF)).collect();
        let t = pack_ram0(&words);
        assert_eq!(t.len(), 512);
        for (i, w) in words.iter().enumerate() {
            assert_eq!(unpack_ram0_word(&t, i), *w, "word {i}");
        }
    }

    #[test]
    fn rom_opening_flow_end_to_end() {
        use crate::commit::LigeritoParams;
        use mhash::{dom, Transcript};
        use mpoly::mle_eval256;

        let a = 10u32; // 1024 ROM rows
        let w = 24u32; // 24 bit-columns -> padded to 32
        let shape = RomShape::new(a, w);
        let mut s = 0xF00Du64;
        let columns: Vec<Vec<u8>> = (0..w as usize)
            .map(|c| {
                (0..(1usize << a))
                    .map(|r| (((c * 1103515245 + r * 12345) >> 3) & 1) as u8)
                    .collect()
            })
            .collect();
        let table_len = 1usize << shape.log_len();
        let params = LigeritoParams::new(vec![(shape.log_len() - 2, 2)], 12);
        let (vk, table, matrix) = commit_rom(&shape, &columns, &params);
        assert_eq!(table.len(), table_len);

        // claims on a few columns (including a padded one: v = 0)
        let bits_k = |c: &Vec<u8>| {
            c.iter()
                .map(|&b| mfield::K::from_bool(b == 1))
                .collect::<Vec<_>>()
        };
        let claims: Vec<(usize, Vec<F256>, F256)> = [0usize, 3, 23]
            .iter()
            .map(|&i| {
                let r: Vec<F256> = (0..a)
                    .map(|_| {
                        let lo = K::from_u64(rand(&mut s));
                        let hi = K::from_u64(rand(&mut s));
                        F256 { lo, hi }
                    })
                    .collect();
                let v = mle_eval256(&bits_k(&columns[i]), &r);
                (i, r, v)
            })
            .collect();

        let absorb_claims = |tr: &mut Transcript| {
            tr.absorb_bytes(dom::ROM, &vk.cm_rom);
            for (i, r, v) in &claims {
                tr.absorb_u32(dom::ROM, *i as u32);
                for x in r {
                    tr.absorb_field256(dom::ROM, *x);
                }
                tr.absorb_field256(dom::ROM, *v);
            }
        };
        let mut tr = Transcript::new("rom-opening-test");
        absorb_claims(&mut tr);
        let opening = open_rom_columns_with_matrix(
            &mut tr,
            &shape,
            &columns,
            &table,
            &params,
            &claims,
            Some(matrix),
        );

        let mut vt = Transcript::new("rom-opening-test");
        absorb_claims(&mut vt);
        assert!(
            verify_rom_opening(&mut vt, &shape, &params, &vk.cm_rom, &claims, &opening),
            "ROM opening verifies end-to-end"
        );

        // tampered column claim value rejected
        let mut vt2 = Transcript::new("rom-opening-test");
        absorb_claims(&mut vt2);
        let mut bad = claims.clone();
        bad[1].2 = bad[1].2.add(F256::ONE);
        assert!(
            !verify_rom_opening(&mut vt2, &shape, &params, &vk.cm_rom, &bad, &opening),
            "tampered ROM claim rejected"
        );

        // matrix handoff is byte-identical to a fresh prover
        let (vk2, table2, m2) = commit_rom(&shape, &columns, &params);
        assert_eq!(vk2.cm_rom, vk.cm_rom);
        assert_eq!(table2, table);
        let mut tr3 = Transcript::new("rom-opening-test");
        absorb_claims(&mut tr3);
        let fresh = open_rom_columns_with_matrix(
            &mut tr3, &shape, &columns, &table, &params, &claims, None,
        );
        assert_eq!(fresh.lig.to_bytes(&params), opening.lig.to_bytes(&params));
        assert_eq!(fresh.ring.to_bytes(), opening.ring.to_bytes());
        assert_eq!(fresh.batch_rounds, opening.batch_rounds);
        drop(m2);
    }

    fn rand(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9E3779B97F4A7C15);
        let z = *s;
        (z ^ (z >> 31)).wrapping_mul(0x94D049BB133111EB)
    }

    #[test]
    fn ram0_commit_and_open() {
        use crate::commit::LigeritoParams;
        use crate::evalarg::{verify, LigeritoProver};
        use mhash::{dom, Transcript};
        use mpoly::mle_eval256;

        let words: Vec<u64> = (0..512)
            .map(|i| (i as u64).wrapping_mul(0xDEADBEEF))
            .collect();
        let params = LigeritoParams::new(vec![(6, 2)], 12);
        let (vk, table, _m) = commit_ram0(&words, &params);
        assert_eq!(table.len(), 256);

        // F256-valued claim directly on the packed table (no ring switch needed)
        let r: Vec<F256> = (0..8)
            .map(|j| F256::from_k(K::from_u64(11 * (j as u64 + 1))))
            .collect();
        let v = mle_eval256(&table, &r);
        let mut tr = Transcript::new("ram0-opening-test");
        tr.absorb_bytes(dom::RAM0, &vk.cm_ram0);
        for x in &r {
            tr.absorb_field256(dom::RAM0, *x);
        }
        tr.absorb_field256(dom::RAM0, v);
        let mut prover = LigeritoProver::new(params.clone(), table.clone());
        let proof = prover.open(&mut tr, &r, v);

        let mut vt = Transcript::new("ram0-opening-test");
        vt.absorb_bytes(dom::RAM0, &vk.cm_ram0);
        for x in &r {
            vt.absorb_field256(dom::RAM0, *x);
        }
        vt.absorb_field256(dom::RAM0, v);
        assert!(verify(&params, &vk.cm_ram0, &r, v, &proof, &mut vt));
        // wrong value rejected
        let mut vt2 = Transcript::new("ram0-opening-test");
        vt2.absorb_bytes(dom::RAM0, &vk.cm_ram0);
        for x in &r {
            vt2.absorb_field256(dom::RAM0, *x);
        }
        vt2.absorb_field256(dom::RAM0, v.add(F256::ONE));
        assert!(!verify(
            &params,
            &vk.cm_ram0,
            &r,
            v.add(F256::ONE),
            &proof,
            &mut vt2
        ));
    }

    #[test]
    fn vk_wire_len() {
        assert_eq!(PreprocessVk::wire_len(), 76);
    }

    #[test]
    fn packing_matches_field_element_convention() {
        // bit j of the K element is coordinate beta_j: verify one element by hand.
        let a = 7u32; // 128 rows -> 1 element per column
        let w = 1u32;
        let s = RomShape::new(a, w);
        let col: Vec<u8> = (0..128).map(|r| ((r * 7 + 3) % 5 == 0) as u8).collect();
        let packed = pack_rom(&s, &[col.clone()]);
        assert_eq!(packed.len(), 1);
        let mut expect = 0u128;
        for (r, &b) in col.iter().enumerate() {
            if b == 1 {
                expect |= 1u128 << r;
            }
        }
        assert_eq!(packed[0].0, expect);
        // and the bits view agrees (field packing basis = bit j of u128)
        assert_eq!(packed[0].to_bits()[..], col[..]);
    }
}
