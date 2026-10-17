//! End-to-end Construction 3 assembly (largest sound subset today): run the
//! guest on the micro engine, build the marith trace, run Virtual Spartan,
//! bind the segment claims with MosaicPCS, and emit/verify a proof.bin-shaped
//! artifact (sections SECTION_VS, SECTION_MOSAIC in protocol order).
//!
//! Statement bound by the transcript: (a_rom, log_t, input32, output bytes)
//! + cm_G. What this proves TODAY (honest): the committed witness mosaic G
//! satisfies the s2 (arithmetic) relation of the dual system at the public
//! input. Instruction semantics (s1), memory arguments (Twists/Routers) and
//! fetch binding (Shout) are pending Q1/Q2/Q3 — see
//! pages/magnetar-rust/core/m3-engine.md. The shipped CLI keeps the audit
//! argument until those land (engine::Scheme flip rule).

use crate::pcs::{pcs_proof_from_bytes, pcs_proof_to_bytes, prove_pcs, verify_pcs, PcsProof};
use crate::protocol3::{build_vs, prove_vs, verify_vs, vs_proof_from_bytes, vs_proof_to_bytes};
use crate::wire::{
    ProofReader, ProofWriter, PublicJson, SectionReader, Vk, SECTION_MOSAIC, SECTION_VS,
};
use mhash::dom;
use mhash::transcript::Transcript;

pub const C3_TRANSCRIPT: &str = "magnetar-m3-c3";

pub struct C3Proof {
    pub log2_t: u32,
    pub retired: u32,
    pub vs_section: Vec<u8>,
    pub mosaic_section: Vec<u8>,
    pub output: Vec<u8>,
}

/// Full proving pipeline over the real engine.
pub fn prove_c3(
    prog: &mvm::elf::Program,
    input: &[u8; 32],
    budget: u64,
) -> Result<C3Proof, String> {
    let sys = build_vs(prog, input, budget)?;
    let retired = sys
        .w_rows
        .len()
        .checked_sub(1)
        .map(|_| ())
        .ok_or("empty trace")?;
    let _ = retired;
    // Output bytes from the micro run (recomputed cheaply; the halted record
    // set is what build_vs already ran).
    let exp = mvm::virt::expand(prog).map_err(|e| format!("expand: {e}"))?;
    let end = mvm::micro::run_micro(prog, &exp, *input, budget)
        .map_err(|f| format!("guest fault: {f:?}"))?;
    let (out, retired) = match end {
        mvm::micro::MicroEnd::Halted {
            output, retired, ..
        } => (output, retired as u64),
        mvm::micro::MicroEnd::NotHalted { .. } => {
            return Err("guest did not halt within budget".into())
        }
    };
    // w_rows are the halted-state-padded table: exactly 2^log_t rows with
    // retired instructions strictly inside it (halt-then-pad semantics).
    debug_assert!(sys.w_rows.len() == 1usize << sys.log_t);
    debug_assert!((retired as usize) < sys.w_rows.len());
    let mut ts = Transcript::new(C3_TRANSCRIPT);
    // R3-M4: bind the full vk identity FIRST — the verifier checks the proof
    // against ITS vk bytes; a proof for a different program must not verify.
    let vk = crate::preprocess::preprocess(prog)
        .map_err(|e| format!("vk derivation for statement binding: {e}"))?
        .vk;
    ts.absorb_bytes(dom::VSO, &vk.to_bytes());
    let (vs_proof, _) = prove_vs(&sys, input, &mut ts)?;
    // Bind the public output before the PCS stage (statement component).
    ts.absorb_bytes(dom::VSO, &out);
    let w_bits: Vec<Vec<u8>> = sys
        .w_rows
        .iter()
        .map(|r| r.iter().map(|k| (k.0 & 1) as u8).collect())
        .collect();
    // Claims as the verifier reconstructs them (points included). The
    // replay transcript must be seeded EXACTLY like the real one: vk bytes
    // first (R3-M4), then the VS statement — otherwise the reconstructed
    // claim points desync from the verifier's actual challenges.
    let claims = {
        let mut tv = Transcript::new(C3_TRANSCRIPT);
        tv.absorb_bytes(dom::VSO, &vk.to_bytes());
        verify_vs(sys.a_rom, sys.log_t, input, &vs_proof, &mut tv)?
    };
    let pcs = prove_pcs(&w_bits, sys.a_rom, sys.log_t, &claims, &mut ts)?;
    Ok(C3Proof {
        log2_t: sys.log_t,
        retired: retired as u32,
        vs_section: vs_proof_to_bytes(&vs_proof),
        mosaic_section: pcs_proof_to_bytes(&pcs, sys.log_t, sys.a_rom),
        output: out,
    })
}

/// Serialize to the proof.bin framing (header + sections in protocol order).
pub fn c3_to_bytes(p: &C3Proof) -> Vec<u8> {
    let mut w = ProofWriter::new(p.log2_t, p.retired);
    w.section(|b| b.extend_from_slice(&p.vs_section));
    w.section(|b| b.extend_from_slice(&p.mosaic_section));
    w.finish()
}

pub fn c3_from_bytes(bytes: &[u8]) -> Result<C3Proof, String> {
    let (mut r, log2_t, retired) = ProofReader::new(bytes).map_err(|e| e.to_string())?;
    let vs = r
        .next_section()
        .transpose()
        .map_err(|e| e.to_string())?
        .ok_or("missing VS section")?;
    let mos = r
        .next_section()
        .transpose()
        .map_err(|e| e.to_string())?
        .ok_or("missing Mosaic section")?;
    if r.next_section().is_some() {
        return Err("unexpected trailing section".into());
    }
    Ok(C3Proof {
        log2_t,
        retired,
        vs_section: vs.to_vec(),
        mosaic_section: mos.to_vec(),
        output: Vec::new(),
    })
}

/// Jailed verification: vk (Construction 3 flavor) + proof + public input.
pub fn verify_c3(
    vk: &Vk,
    input: &[u8; 32],
    output: &[u8],
    bytes: &[u8],
) -> Result<(), String> {
    if vk.flags & 1 != 1 {
        return Err("vk is not a Construction 3 key".into());
    }
    let p = c3_from_bytes(bytes)?;
    if p.log2_t >= 32 || (1u64 << p.log2_t) < p.retired as u64 {
        return Err("retired out of range".into());
    }
    let log_t = p.log2_t;
    // Statement checks against the vk.
    if log_t > 24 {
        return Err("trace length out of supported range".into());
    }
    let a_rom = vk.log_rows_rom;
    let mut ts = Transcript::new(C3_TRANSCRIPT);
    // R3-M4: mirror the prover's vk binding (exact same bytes, same position).
    ts.absorb_bytes(dom::VSO, &vk.to_bytes());
    let vs_proof = vs_proof_from_bytes(&p.vs_section)?;
    let claims = verify_vs(a_rom, log_t, input, &vs_proof, &mut ts)?;
    ts.absorb_bytes(dom::VSO, output);
    let pcs = pcs_proof_from_bytes(&p.mosaic_section, log_t, a_rom)?;
    verify_pcs(a_rom, log_t, &claims, &pcs, &mut ts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_fib() -> mvm::elf::Program {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../guests/committed/fibonacci.elf"),
        )
        .expect("committed fibonacci.elf");
        mvm::elf::load(&bytes).expect("load")
    }

    #[test]
    fn c3_roundtrip_wire_and_tamper() {
        let prog = load_fib();
        let input = [7u8; 32];
        let p = prove_c3(&prog, &input, 1 << 13).expect("prove_c3");
        let bytes = c3_to_bytes(&p);
        let vk = Vk {
            security_bits: 120,
            flags: 1,
            program_sha256: prog.sha256,
            cm_rom: [0; 32],
            log_rows_rom: {
                let exp = mvm::virt::expand(&prog).unwrap();
                exp.a_rom
            },
            cols_rom: 0,
            cm_ram0: [0; 32],
            log_words_ram: 0,
            entry_micro_pc: 0,
            machine_config_hash: [0; 32],
        };
        verify_c3(&vk, &input, &p.output, &bytes).expect("verify_c3");
        // Tamper: flip a byte inside the VS section.
        let mut bad = bytes.clone();
        bad[20] ^= 1;
        assert!(verify_c3(&vk, &input, &p.output, &bad).is_err());
        // Tamper: wrong output binding.
        let mut out2 = p.output.clone();
        if out2.is_empty() {
            out2.push(0);
        } else {
            out2[0] ^= 1;
        }
        assert!(verify_c3(&vk, &input, &out2, &bytes).is_err());
        // Public json round-trip of the statement.
        let pubj = PublicJson {
            program_hex: crate::audit::hex(&prog.sha256),
            input_hex: crate::audit::hex(&input),
            output_hex: crate::audit::hex(&p.output),
        };
        let back = PublicJson::from_json(&pubj.to_json()).unwrap();
        assert_eq!((back.program_hex, back.input_hex, back.output_hex),
                   (pubj.program_hex.clone(), pubj.input_hex.clone(), pubj.output_hex.clone()));
        // structural: trailing garbage rejected
        let mut bad2 = bytes.clone();
        bad2.extend_from_slice(&[0u8, 0, 0, 0, 1]);
        assert!(verify_c3(&vk, &input, &p.output, &bad2).is_err());
        let _ = SectionReader::new(&p.vs_section);
    }
}

#[cfg(test)]
mod more_tests {
    use super::*;

    fn load_guest(name: &str) -> Option<mvm::elf::Program> {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../guests/committed")
            .join(format!("{name}.elf"));
        let bytes = std::fs::read(p).ok()?;
        mvm::elf::load(&bytes).ok()
    }

    #[test]
    fn c3_second_guest_roundtrip() {
        let Some(prog) = load_guest("hot-cell-increment") else {
            eprintln!("hot-cell-increment.elf not committed; skipping");
            return;
        };
        let input = [0x11u8; 32];
        let p = prove_c3(&prog, &input, 1 << 13).expect("prove_c3");
        let bytes = c3_to_bytes(&p);
        let a_rom = mvm::virt::expand(&prog).unwrap().a_rom;
        let vk = Vk {
            security_bits: 120,
            flags: 1,
            program_sha256: prog.sha256,
            cm_rom: [0; 32],
            log_rows_rom: a_rom,
            cols_rom: 0,
            cm_ram0: [0; 32],
            log_words_ram: 0,
            entry_micro_pc: 0,
            machine_config_hash: [0; 32],
        };
        verify_c3(&vk, &input, &p.output, &bytes).expect("verify_c3");
        let mut bad = bytes.clone();
        let last = bad.len() - 3;
        bad[last] ^= 1;
        assert!(verify_c3(&vk, &input, &p.output, &bad).is_err());
    }
}
