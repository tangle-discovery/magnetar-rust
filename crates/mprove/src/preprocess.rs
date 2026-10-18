//! Construction 3 preprocess: commit ROM and initial RAM via Ligerito (mpcs)
//! into the binding 155-byte Vk layout. Replaces the audit-era Merkle vk.
//!
//! Committed tables (binding choices, mirrored in docs/SOUNDNESS.md):
//! - cm_ROM: the full ROM bitmap (rows x width_bits, row-major bit order from
//!   `RomRow::to_bits`), flattened and packed 128 bits per K element
//!   (packing basis), committed as ONE Ligerito table. log_rows_rom = a_rom,
//!   cols_rom = width_bits(a_rom).
//! - cm_RAM0: the initial DMEM word table — dsegs laid out at their byte
//!   addresses from word 0, one u64 word per K element (canonical subfield
//!   embedding: coordinates above 64 are zero), zero-padded to a power-of-two
//!   length >= 2^6 (mpcs minimum). log_words_ram = log2(word count).
//!   Addresses above the table are handled by the zero-tail identity at
//!   proof time (M̂0(r) = Π_high(1−r_i)·Î(r_low)); nothing extra here.

use crate::wire::Vk;
use mfield::K;
use mvm::elf::Program;
use mvm::rom::Rom;

pub struct Preprocessed {
    pub vk: Vk,
    /// Packed ROM table (the committed T for cm_ROM).
    pub rom_table: Vec<K>,
    /// RAM0 word table (the committed T for cm_RAM0).
    pub ram_table: Vec<K>,
}

/// Build ROM from the program's virtual expansion.
pub fn build_rom(prog: &Program) -> Result<Rom, String> {
    let exp = mvm::virt::expand(prog).map_err(|e| format!("expand: {e}"))?;
    Ok(Rom::build(&exp))
}

/// ROM bitmap flattened row-major and packed 128 bits per K.
pub fn rom_table(rom: &Rom) -> Vec<K> {
    let mut bits: Vec<u8> = Vec::with_capacity(rom.rows.len() * 128);
    for row in &rom.rows {
        // to_bits already emits width_bits(a_rom) bits, row-major.
        bits.extend_from_slice(&row.to_bits(rom.a_rom));
    }
    // Zero-pad to a whole number of K elements.
    while bits.len() % 128 != 0 {
        bits.push(0);
    }
    bits.chunks(128)
        .map(|c| {
            let mut v = 0u128;
            for (j, b) in c.iter().enumerate() {
                v |= ((*b as u128) & 1) << j;
            }
            K(v)
        })
        .collect()
}

/// Initial RAM word table from the program's data segments.
pub fn ram0_table(prog: &Program) -> Vec<K> {
    // Image over [0, max_end) of all dseg bytes; words are 8-byte LE.
    let mut end = 0usize;
    for &(base, ref bytes) in prog.dsegs.iter() {
        end = end.max(base as usize + bytes.len());
    }
    let words = end.div_ceil(8);
    let mut image = vec![0u8; words * 8];
    for &(base, ref bytes) in prog.dsegs.iter() {
        image[base as usize..base as usize + bytes.len()].copy_from_slice(bytes);
    }
    let mut t: Vec<K> = image
        .chunks(8)
        .map(|w| K::from_u64(u64::from_le_bytes(w.try_into().unwrap())))
        .collect();
    // Same target as `ram0_word_list` (the committed bit table's word axis):
    // the 128-word floor AND a power-of-two length — guests with dsegs
    // larger than the floor produced non-pow2 bit tables and the RAM0
    // opening rejected them ("bit table not a power-of-two length"; caught
    // on stream-copy in the merged-tree battery).
    let target = t.len().next_power_of_two().max(RAM0_MIN_WORDS);
    t.resize(target, K::ZERO);
    t
}

/// Initial RAM word list (u64 view of the dseg image, zero-padded to the mpcs
/// minimum word count 2^6 — the committed bit table's word axis).
pub fn ram0_word_list(prog: &Program) -> Vec<u64> {
    let mut end = 0usize;
    for &(base, ref bytes) in prog.dsegs.iter() {
        end = end.max(base as usize + bytes.len());
    }
    let words = end.div_ceil(8);
    let mut image = vec![0u8; words * 8];
    for &(base, ref bytes) in prog.dsegs.iter() {
        image[base as usize..base as usize + bytes.len()].copy_from_slice(bytes);
    }
    let mut t: Vec<u64> = image
        .chunks(8)
        .map(|w| u64::from_le_bytes(w.try_into().unwrap()))
        .collect();
    // Same target as `ram0_table`: 128-word floor AND a power-of-two word
    // count (the committed bit table must be a pow2 bit length).
    let target = t.len().next_power_of_two().max(RAM0_MIN_WORDS);
    t.resize(target, 0);
    t
}

/// RAM0 bit table: index = bit c + 64·k (c low 6 vars, k high) — the
/// Î-claim geometry of the TwistRam stage and the RAM0 opening.
/// Minimum committed word count (the bit table is words x 64 >= 2^13).
pub const RAM0_MIN_WORDS: usize = 128;

pub fn ram0_bit_table(words: &[u64]) -> Vec<u8> {
    let mut bits = vec![0u8; words.len() * 64];
    for (k, &w) in words.iter().enumerate() {
        for c in 0..64 {
            bits[(k << 6) | c] = ((w >> c) & 1) as u8;
        }
    }
    bits
}

/// Full preprocess: expand, build ROM, commit both tables, emit the Vk.
pub fn preprocess(prog: &Program) -> Result<Preprocessed, String> {
    let exp = mvm::virt::expand(prog).map_err(|e| format!("expand: {e}"))?;
    let rom = Rom::build(&exp);
    rom.selfcheck().map_err(|e| format!("rom selfcheck: {e}"))?;
    let entry_micro_pc = exp.entry_micro_pc;
    let rtable = rom_table(&rom);
    let atable = ram0_table(prog);
    // Pad both committed tables to the mpcs minimum (2^6 K-elements) with
    // zero elements. The vk fields describe the LOGICAL structures (a_rom
    // rows, width_bits cols; ram words); the committed table is the bitmap
    // zero-extended at the end — claims map into the first bits, and the
    // Shout->ROM wiring (step C) opens against this same padded table.
    let min = 64usize;
    let mut rtable = rtable;
    if rtable.len() < min {
        rtable.resize(rtable.len().next_power_of_two().max(min), K::ZERO);
    } else if !rtable.len().is_power_of_two() {
        rtable.resize(rtable.len().next_power_of_two(), K::ZERO);
    }
    // cm_RAM0 commits the initial-RAM BIT table (word k low-coordinates × 64
    // bit columns, index = bit c + 64·k — the memory lead's Î-claim geometry:
    // a claim at [q(6) ‖ r_low(log_words)] is the MLE of the eq6-compressed
    // word table, opened by mprove::pcs::open_bit_table_claims against this
    // commitment). Packed 128 bits per K element (two words per element).
    let rom_bits = crate::memstages::rom_bit_table(&rom);
    let rom_log = rom_bits.len().trailing_zeros() as u32;
    let (cm_rom, _mat) = mpcs::commit::commit(
        &mpcs::ringswitch::pack_bits(&rom_bits),
        &mpcs::params::params_for_log_len(rom_log - 7),
    );
    let ram0_words = ram0_word_list(prog);
    let ram0_bits = ram0_bit_table(&ram0_words);
    let ram0_log = ram0_bits.len().trailing_zeros() as u32;
    let (cm_ram0, _mat) = mpcs::commit::commit(
        &mpcs::ringswitch::pack_bits(&ram0_bits),
        &mpcs::params::params_for_log_len(ram0_log - 7),
    );
    let width_bits = mvm::rom::RomRow::width_bits(rom.a_rom);
    Ok(Preprocessed {
        vk: Vk {
            security_bits: 120,
            flags: 1, // flags bit 0: mpcs-backed commitments (audit fallback = 0)
            program_sha256: prog.sha256,
            cm_rom,
            log_rows_rom: rom.a_rom,
            cols_rom: width_bits as u32,
            cm_ram0,
            log_words_ram: atable.len().trailing_zeros(),
            entry_micro_pc,
            machine_config_hash: crate::protocol3::machine_constraint_hash(rom.a_rom),
        },
        rom_table: rtable,
        ram_table: atable,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fibonacci_program() -> Program {
        // Build from the committed guest ELF if present (repo root).
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../guests/committed/fibonacci.elf");
        match std::fs::read(&p) {
            Ok(bytes) => mvm::elf::load(&bytes).expect("fibonacci.elf loads"),
            Err(_) => {
                // Fallback: smallest synthetic program with one data segment.
                Program {
                    xsegs: vec![(0x1000, 4)],
                    dsegs: vec![(0x2000, vec![1u8; 16])],
                    entry: 0x1000,
                    sha256: [0xAB; 32],
                    ximgs: vec![(0x1000, vec![0x13, 0x05, 0x00, 0x00])],
                }
            }
        }
    }

    #[test]
    fn rom_table_packing_roundtrip() {
        let rom = build_rom(&fibonacci_program()).expect("rom");
        let t = rom_table(&rom);
        assert!(t.len() >= 1);
        // Bit j of element i is bitmap bit 128*i + j.
        let bits: Vec<u8> = rom
            .rows
            .iter()
            .flat_map(|r| r.to_bits(rom.a_rom).into_iter())
            .collect();
        for (i, want) in bits.iter().enumerate().take(1000) {
            let elem = t[i / 128].0;
            assert_eq!(((elem >> (i % 128)) & 1) as u8, *want, "bit {i}");
        }
    }

    #[test]
    fn ram0_table_layout() {
        let prog = Program {
            xsegs: vec![(0x1000, 4)],
            dsegs: vec![(0x2000, vec![1, 2, 3, 4, 5, 6, 7, 8, 9])],
            entry: 0x1000,
            sha256: [0; 32],
            ximgs: vec![],
        };
        let t = ram0_table(&prog);
        assert!(t.len() >= 64);
        // Word at byte 0x2000 (= word index 0x400) is little-endian 1..8.
        assert_eq!(
            t[0x400],
            K::from_u64(u64::from_le_bytes([1, 2, 3, 4, 5, 6, 7, 8]))
        );
        // Byte 9 spills into the next word's low byte.
        assert_eq!(t[0x401], K::from_u64(9));
        // Everything else zero.
        assert_eq!(t[0], K::ZERO);
        assert_eq!(t[63], K::ZERO);
    }

    #[test]
    fn preprocess_commits_and_vk_shape() {
        let prog = fibonacci_program();
        let pp = preprocess(&prog).expect("preprocess");
        assert_eq!(pp.vk.to_bytes().len(), crate::wire::VK_SERIALIZED_LEN);
        assert_eq!(pp.vk.flags & 1, 1);
        assert!(pp.vk.log_rows_rom >= 1);
        assert!(pp.vk.log_words_ram >= 6);
        assert_ne!(pp.vk.cm_rom, [0u8; 32]);
        assert_ne!(pp.vk.cm_ram0, [0u8; 32]);
    }
}
