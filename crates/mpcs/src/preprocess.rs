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
        RomShape { a_rom, width_bits, cols_padded }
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
pub fn pack_rom(shape: &RomShape, columns: &[Vec<u8>]) -> Vec<K> {
    assert_eq!(columns.len() as u32, shape.width_bits, "column count");
    let col_elems = 1usize << shape.log_col_len();
    let mut out = vec![K::ZERO; (1usize << shape.log_col_len()) * shape.cols_padded as usize];
    for (c, col) in columns.iter().enumerate() {
        assert_eq!(col.len(), 1usize << shape.a_rom, "column length");
        let base = c * col_elems;
        for (r, &bit) in col.iter().enumerate() {
            if bit & 1 == 1 {
                out[base + (r >> 7)].0 |= 1u128 << (r & 127);
            }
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
    assert!(words.len().is_power_of_two() && words.len() >= 2, "pow2 words");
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

#[cfg(test)]
mod tests {
    use super::*;

    fn bits_of(bytes: &[u8]) -> Vec<u8> {
        bytes.iter().flat_map(|b| (0..8).map(|i| (b >> i) & 1).collect::<Vec<_>>()).collect()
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
            let mut x = (c as u64).wrapping_mul(0x9E3779B97F4A7C15).wrapping_add(12345);
            for r in col.iter_mut() {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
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
