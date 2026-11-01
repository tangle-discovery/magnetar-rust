//! Construction 3 preprocess: commit ROM and initial RAM via Ligerito (mpcs)
//! into the binding 155-byte Vk layout. Replaces the audit-era Merkle vk.
//!
//! Committed tables (binding choices, mirrored in docs/SOUNDNESS.md):
//! - cm_ROM: column-major ROM bits, padded columns and minimum2^13 bits;
//!   canonical Lagrange packing. Returned table equals the committed table.
//! - cm_RAM0: compact128-bit rows, real29 word-address bits and64 value bits.
//!   log_words_ram is log2(rows), independent of the address span. Returned
//!   table equals the committed table; every sparse reduction terminal is
//!   authenticated against this key's root. Padding rows/columns are zero.

use crate::wire::Vk;
use mfield::K;
use mvm::elf::Program;
use mvm::rom::Rom;

pub struct Preprocessed {
    pub vk: Vk,
    /// Canonical packed column-major ROM bit table committed by cm_ROM.
    pub rom_table: Vec<K>,
    /// Compact128-bit initial-image rows, exactly committed by cm_RAM0.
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

/// Compact initial RAM rows: low29 address bits, high64 value bits.
/// The number of rows depends only on nonzero words, not the address span.
pub fn ram0_table(prog: &Program) -> Result<Vec<K>, String> {
    Ok(crate::ram_initial::InitialImage::from_program(prog)?.packed_table())
}

/// Full preprocess: expand, build ROM, commit both tables, emit the Vk.
pub fn preprocess(prog: &Program) -> Result<Preprocessed, String> {
    let exp = mvm::virt::expand(prog).map_err(|e| format!("expand: {e}"))?;
    let rom = Rom::build(&exp);
    rom.selfcheck().map_err(|e| format!("rom selfcheck: {e}"))?;
    let entry_micro_pc = exp.entry_micro_pc;
    // Preserve the joint PCS preprocessor's exact-table identity.
    let rom_bits = crate::memstages::rom_bit_table(&rom);
    let rom_log = rom_bits.len().trailing_zeros() as u32;
    let rtable = mpcs::ringswitch::pack_bits(&rom_bits);
    let (cm_rom, _mat) = mpcs::commit::commit(
        &rtable,
        // [route A] the preprocess bit-table commitments keep the
        // subspace-Lagrange encoder: cm_ROM/cm_RAM0 are IN THE VK, and the
        // vk bytes must not move across the tensor landing.
        &mpcs::params::params_for_log_len_lagrange(rom_log - 7),
    );
    let ram0_bits = crate::ram_initial::InitialImage::from_program(prog)?.bit_table();
    let ram0_log = ram0_bits.len().trailing_zeros() as u32;
    let atable = mpcs::ringswitch::pack_bits(&ram0_bits);
    let (cm_ram0, _mat) = mpcs::commit::commit(
        &atable,
        &mpcs::params::params_for_log_len_lagrange(ram0_log - 7),
    );
    let width_bits = mvm::rom::RomRow::width_bits(rom.a_rom);
    Ok(Preprocessed {
        vk: Vk {
            security_bits: 120,
            flags: 3, // PCS-backed commitments and sparse real29 RAM0 rows
            program_sha256: prog.sha256,
            cm_rom,
            log_rows_rom: rom.a_rom,
            cols_rom: width_bits as u32,
            cm_ram0,
            log_words_ram: ram0_log - 7,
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
        let t = ram0_table(&prog).expect("ram0 table");
        assert_eq!(t.len(), 128);
        assert_eq!(t[0], K(0x400 | ((u64::from_le_bytes([1,2,3,4,5,6,7,8]) as u128) << 64)));
        assert_eq!(t[1], K(0x401 | (9u128 << 64)));
        assert!(t[2..].iter().all(|x| *x == K::ZERO));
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
        let rparams =
            mpcs::params::params_for_log_len_lagrange(pp.rom_table.len().trailing_zeros());
        let aparams =
            mpcs::params::params_for_log_len_lagrange(pp.ram_table.len().trailing_zeros());
        assert_eq!(
            mpcs::commit::commit(&pp.rom_table, &rparams).0,
            pp.vk.cm_rom
        );
        assert_eq!(
            mpcs::commit::commit(&pp.ram_table, &aparams).0,
            pp.vk.cm_ram0
        );
    }
}
