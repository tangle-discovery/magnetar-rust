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

use crate::memstages::{
    build_tape_tables, prove_tape, tape_stage_from_bytes, tape_stage_to_bytes, verify_tape,
    TapeStageProof,
};
use crate::pcs::{pcs_proof_from_bytes, pcs_proof_to_bytes, prove_pcs, verify_pcs, PcsProof};
use crate::protocol3::{build_vs, prove_vs, verify_vs, vs_proof_from_bytes, vs_proof_to_bytes};
use crate::wire::{
    ProofReader, ProofWriter, PublicJson, SectionReader, Vk, SECTION_MOSAIC,
    SECTION_TWIST_TAPE, SECTION_VS,
};
use mhash::dom;
use mhash::transcript::Transcript;

pub const C3_TRANSCRIPT: &str = "magnetar-m3-c3";

pub struct C3Proof {
    pub log2_t: u32,
    pub retired: u32,
    pub log_l2: u32,
    pub vs_section: Vec<u8>,
    pub tape_section: Vec<u8>,
    pub shout_section: Vec<u8>,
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
    let exp = mvm::virt::expand(prog).map_err(|e| format!("expand: {e}"))?;
    let end = mvm::micro::run_micro(prog, &exp, *input, budget)
        .map_err(|f| format!("guest fault: {f:?}"))?;
    let (out, retired) = match end {
        mvm::micro::MicroEnd::Halted { output, retired, .. } => (output, retired),
        mvm::micro::MicroEnd::NotHalted { .. } => {
            return Err("guest did not halt within budget".into())
        }
    };
    let mut ts = Transcript::new(C3_TRANSCRIPT);
    // R3-M4: bind the full vk identity FIRST (proof must verify only against
    // the vk exactly as derived from this program).
    let vk = crate::preprocess::preprocess(prog)
        .map_err(|e| format!("vk derivation for statement binding: {e}"))?
        .vk;
    ts.absorb_bytes(dom::VSO, &vk.to_bytes());
    let (vs_proof, _) = prove_vs(&sys, input, &mut ts)?;
    ts.absorb_bytes(dom::VSO, &out);
    let w_bits: Vec<Vec<u8>> = sys
        .w_rows
        .iter()
        .map(|r| r.iter().map(|k| (k.0 & 1) as u8).collect())
        .collect();
    let vs_claims = {
        // R3-M4: replay seeded exactly like the real transcript.
        let mut tv = Transcript::new(C3_TRANSCRIPT);
        tv.absorb_bytes(dom::VSO, &vk.to_bytes());
        verify_vs(sys.a_rom, sys.log_t, input, &vs_proof, &mut tv)?
    };
    let layout = marith::layout::Layout::new(sys.a_rom, 30, sys.log_t);
    let spec_of = |id: marith::layout::SegId| {
        layout
            .segs
            .iter()
            .find(|s| s.id == id)
            .ok_or_else(|| format!("layout without {id:?}"))
            .cloned()
            .unwrap()
    };
    // ---- TwistTape stage ----
    let tape_spec = spec_of(marith::layout::SegId::Tape);
    let tape_base = tape_spec.base as usize;
    let tape_code = marith::layout::SegId::Tape.code();
    let tape_alloc = tape_spec.alloc.trailing_zeros() as usize;
    let tt = build_tape_tables(&w_bits, tape_base, &out, sys.log_t)?;
    let log_l2 = tt.log_l2;
    let t = 1usize << sys.log_t;
    let tape_bits: Vec<u8> = (0..(1usize << tape_alloc) * t)
        .map(|i| w_bits[i >> tape_alloc][tape_base + (i & ((1 << tape_alloc) - 1))])
        .collect();
    let (tape_proof, tape_claims) =
        prove_tape(&tt, tape_code, tape_alloc, &tape_bits, &mut ts)?;
    // ---- Shout stage ----
    let rom = mvm::rom::Rom::build(&exp);
    let pc_spec = spec_of(marith::layout::SegId::Pc);
    let fetch_spec = spec_of(marith::layout::SegId::Fetch);
    let width = mvm::rom::RomRow::width_bits(sys.a_rom) as u32;
    let shout_st = crate::memstages::ShoutStage::new(sys.log_t, sys.a_rom, width);
    let (fetch_bits, pc_bits) = crate::memstages::shout_witness_bits(
        &w_bits,
        sys.a_rom,
        sys.log_t,
        pc_spec.base as usize,
        fetch_spec.base as usize,
    );
    let ohf = crate::memstages::build_ohf(&pc_bits, sys.a_rom, sys.log_t);
    let rom_bits = crate::memstages::rom_bit_table(&rom);
    let (shout_proof, shout_claims, rom_claims) = crate::memstages::prove_shout(
        &shout_st,
        &fetch_bits,
        &pc_bits,
        &ohf,
        &rom_bits,
        marith::layout::SegId::Fetch.code(),
        fetch_spec.alloc.trailing_zeros() as usize,
        marith::layout::SegId::Pc.code(),
        pc_spec.alloc.trailing_zeros() as usize,
        &mut ts,
    )?;
    // ---- PCS: witness mosaic (segments + tape aux + OHF) ----
    let lens = crate::memstages::tape_component_lens(sys.log_t, log_l2);
    let mut extra: Vec<(u32, Vec<u8>)> = tt
        .bits
        .iter()
        .cloned()
        .zip(lens.iter())
        .map(|(b, (c, _))| (*c, b))
        .collect();
    extra.push((crate::memstages::AUX_OHF, ohf));
    let mut stage_claims = tape_claims.clone();
    stage_claims.extend(shout_claims.clone());
    let pcs = prove_pcs(&w_bits, sys.a_rom, sys.log_t, &extra, &vs_claims, &stage_claims, &mut ts)?;
    // ---- ROM opening (against the preprocess cm_ROM) ----
    let rom_log = rom_bits.len().trailing_zeros() as u32;
    let (rom_open, _cm) = crate::pcs::open_bit_table_claims(
        &rom_bits,
        &rom_claims,
        rom_log - 7,
        &mut ts,
    )?;
    let extra_lens: Vec<(u32, usize)> = extra
        .iter()
        .map(|(c, b)| (*c, b.len().trailing_zeros() as usize))
        .collect();
    Ok(C3Proof {
        log2_t: sys.log_t,
        retired: retired as u32,
        log_l2,
        vs_section: vs_proof_to_bytes(&vs_proof),
        tape_section: tape_stage_to_bytes(&tape_proof),
        shout_section: crate::memstages::shout_stage_to_bytes(&shout_proof),
        mosaic_section: [
            pcs_proof_to_bytes(&pcs, sys.log_t, sys.a_rom, &extra_lens),
            crate::pcs::bit_table_opening_to_bytes(&rom_open, rom_log - 7),
        ]
        .concat(),
        output: out,
    })
}

/// Serialize to the proof.bin framing (header + sections in protocol order).
pub fn c3_to_bytes(p: &C3Proof) -> Vec<u8> {
    let mut w = ProofWriter::new(p.log2_t, p.retired);
    w.section(|b| b.extend_from_slice(&p.vs_section));
    w.section(|b| b.extend_from_slice(&p.tape_section));
    w.section(|b| b.extend_from_slice(&p.shout_section));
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
    let tape = r
        .next_section()
        .transpose()
        .map_err(|e| e.to_string())?
        .ok_or("missing TwistTape section")?;
    let shout = r
        .next_section()
        .transpose()
        .map_err(|e| e.to_string())?
        .ok_or("missing Shout section")?;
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
        log_l2: 0,
        vs_section: vs.to_vec(),
        tape_section: tape.to_vec(),
        shout_section: shout.to_vec(),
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
    if log_t > 24 {
        return Err("trace length out of supported range".into());
    }
    let a_rom = vk.log_rows_rom;
    let mut ts = Transcript::new(C3_TRANSCRIPT);
    // R3-M4: mirror the prover's vk binding (same bytes, same position).
    ts.absorb_bytes(dom::VSO, &vk.to_bytes());
    let vs_proof = vs_proof_from_bytes(&p.vs_section)?;
    let claims = verify_vs(a_rom, log_t, input, &vs_proof, &mut ts)?;
    ts.absorb_bytes(dom::VSO, output);
    // TwistTape.
    let l2 = output.len().max(1).next_power_of_two();
    let log_l2 = l2.trailing_zeros();
    let layout = marith::layout::Layout::new(a_rom, 30, log_t);
    let spec_of = |id: marith::layout::SegId| {
        layout
            .segs
            .iter()
            .find(|s| s.id == id)
            .ok_or_else(|| format!("layout without {id:?}"))
            .cloned()
            .unwrap()
    };
    let tape_spec = spec_of(marith::layout::SegId::Tape);
    let tape_code = marith::layout::SegId::Tape.code();
    let tape_alloc = tape_spec.alloc.trailing_zeros() as usize;
    let tape_proof = tape_stage_from_bytes(&p.tape_section)?;
    let tape_claims = verify_tape(
        log_t,
        log_l2,
        output.len(),
        tape_code,
        tape_alloc,
        output,
        &tape_proof,
        &mut ts,
    )?;
    // Shout.
    let pc_spec = spec_of(marith::layout::SegId::Pc);
    let fetch_spec = spec_of(marith::layout::SegId::Fetch);
    let width = mvm::rom::RomRow::width_bits(a_rom) as u32;
    let shout_st = crate::memstages::ShoutStage::new(log_t, a_rom, width);
    let shout_proof = crate::memstages::shout_stage_from_bytes(&p.shout_section)?;
    let (shout_claims, rom_claims) = crate::memstages::verify_shout(
        &shout_st,
        pc_spec.alloc.trailing_zeros() as usize,
        fetch_spec.alloc.trailing_zeros() as usize,
        marith::layout::SegId::Pc.code(),
        marith::layout::SegId::Fetch.code(),
        0,
        &shout_proof,
        &mut ts,
    )?;
    // PCS over segments + tape aux + OHF.
    let mut extra: Vec<(u32, usize)> = crate::memstages::tape_component_lens(log_t, log_l2);
    extra.push((crate::memstages::AUX_OHF, log_t as usize + a_rom as usize));
    let mut stage_claims = tape_claims;
    stage_claims.extend(shout_claims);
    // Mosaic section = [pcs bytes][rom opening bytes].
    let rom_log = ((1usize << a_rom) * (width as usize).next_power_of_two())
        .max(1 << 13)
        .trailing_zeros() as u32;
    let rom_params_log = rom_log - 7;
    // The pcs proof is a prefix; the ROM opening follows. Find the split via
    // the pcs codec's own length (round_msgs count from the layout).
    let (lens_codes, l) = {
        let (ml, codes, l) = crate::pcs::mosaic_layout_for(a_rom, log_t, &extra)?;
        let _ = ml;
        (codes, l)
    };
    let _ = lens_codes;
    // pcs bytes length: parse incrementally is complex; instead re-derive
    // from the writer: pcs_to_bytes length is deterministic given the proof
    // — we instead DELIMIT: the c3 writer concatenated [pcs][rom]; decode
    // pcs by trying the codec from the front with the layout's round count.
    let n_rounds = l;
    let pcs_len = crate::pcs::pcs_wire_len(&p.mosaic_section, n_rounds, rom_log as usize + 6)
        .map_err(|e| {
            format!(
                "pcs split (section {}, n_rounds {n_rounds}, rom_log {rom_log}): {e}",
                p.mosaic_section.len()
            )
        })?;
    let pcs = pcs_proof_from_bytes(&p.mosaic_section[..pcs_len], log_t, a_rom, &extra)?;
    verify_pcs(a_rom, log_t, &extra, &claims, &stage_claims, &pcs, &mut ts)?;
    // ROM opening against vk.cm_rom.
    let rom_open = crate::pcs::bit_table_opening_from_bytes(
        &p.mosaic_section[pcs_len..],
        rom_params_log,
        rom_log as usize,
    )?;
    crate::pcs::verify_bit_table_claims(&rom_claims, &vk.cm_rom, &rom_open, rom_params_log, &mut ts)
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
    #[cfg_attr(debug_assertions, ignore = "memory cap: full-size tables; release only")]
    fn c3_roundtrip_wire_and_tamper() {
        let prog = load_fib();
        let input = [7u8; 32];
        let p = prove_c3(&prog, &input, 1 << 13).expect("prove_c3");
        let bytes = c3_to_bytes(&p);
        let vk = {
            let pp = crate::preprocess::preprocess(&prog).unwrap();
            pp.vk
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
    #[cfg_attr(debug_assertions, ignore = "memory cap: full-size tables; release only")]
    fn c3_second_guest_roundtrip() {
        let Some(prog) = load_guest("hot-cell-increment") else {
            eprintln!("hot-cell-increment.elf not committed; skipping");
            return;
        };
        let input = [0x11u8; 32];
        let p = prove_c3(&prog, &input, 1 << 13).expect("prove_c3");
        let bytes = c3_to_bytes(&p);
        let a_rom = mvm::virt::expand(&prog).unwrap().a_rom;
        let vk = {
            let pp = crate::preprocess::preprocess(&prog).unwrap();
            pp.vk
        };
        verify_c3(&vk, &input, &p.output, &bytes).expect("verify_c3");
        let mut bad = bytes.clone();
        let last = bad.len() - 3;
        bad[last] ^= 1;
        assert!(verify_c3(&vk, &input, &p.output, &bad).is_err());
    }
}

#[cfg(test)]
mod claim_audit {
    use super::*;

    #[test]
    #[cfg_attr(debug_assertions, ignore = "memory cap: full-size tables; release only")]
    fn every_c3_claim_matches_its_table() {
        let prog = {
            let bytes = std::fs::read(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../guests/committed/fibonacci.elf"),
            )
            .expect("elf");
            mvm::elf::load(&bytes).unwrap()
        };
        let input = [7u8; 32];
        let p = prove_c3(&prog, &input, 1 << 13).unwrap();
        // Rebuild everything the prover built.
        let sys = crate::protocol3::build_vs(&prog, &input, 1 << 13).unwrap();
        let w_bits: Vec<Vec<u8>> = sys
            .w_rows
            .iter()
            .map(|r| r.iter().map(|k| (k.0 & 1) as u8).collect())
            .collect();
        let layout = marith::layout::Layout::new(sys.a_rom, 30, sys.log_t);
        let tape_spec = layout.segs.iter().find(|s| s.id == marith::layout::SegId::Tape).unwrap();
        let tape_base = tape_spec.base as usize;
        let tape_code = marith::layout::SegId::Tape.code();
        let tape_alloc = tape_spec.alloc.trailing_zeros() as usize;
        let tt = build_tape_tables(&w_bits, tape_base, &p.output, sys.log_t).unwrap();
        let t = 1usize << sys.log_t;
        let tape_bits: Vec<u8> = (0..(1usize << tape_alloc) * t)
            .map(|i| w_bits[i >> tape_alloc][tape_base + (i & ((1 << tape_alloc) - 1))])
            .collect();
        let mut ts = Transcript::new(C3_TRANSCRIPT);
        let (vs_proof, _) = crate::protocol3::prove_vs(&sys, &input, &mut ts).unwrap();
        ts.absorb_bytes(dom::VSO, &p.output);
        let (tape_proof, tape_claims) =
            prove_tape(&tt, tape_code, tape_alloc, &tape_bits, &mut ts).unwrap();
        let _ = tape_proof;
        let lens = crate::memstages::tape_component_lens(sys.log_t, tt.log_l2);
        let mut extra: Vec<(u32, Vec<u8>)> = tt
            .bits
            .iter()
            .cloned()
            .zip(lens.iter())
            .map(|(b, (c, _))| (*c, b))
            .collect();
        let pc_spec = layout
            .segs
            .iter()
            .find(|s| s.id == marith::layout::SegId::Pc)
            .cloned()
            .unwrap();
        let fetch_spec = layout
            .segs
            .iter()
            .find(|s| s.id == marith::layout::SegId::Fetch)
            .cloned()
            .unwrap();
        let (_fb, pcb) = crate::memstages::shout_witness_bits(
            &w_bits,
            sys.a_rom,
            sys.log_t,
            pc_spec.base as usize,
            fetch_spec.base as usize,
        );
        extra.push((
            crate::memstages::AUX_OHF,
            crate::memstages::build_ohf(&pcb, sys.a_rom, sys.log_t),
        ));
        let (comps, codes) = crate::pcs::g_components(&w_bits, sys.a_rom, sys.log_t, &extra).unwrap();
        let mut claims: Vec<(usize, Vec<mfield::K>, mfield::K)> = Vec::new();
        {
            let mut tv = Transcript::new(C3_TRANSCRIPT);
            // R3-M4: seed the audit replay exactly like prove_c3.
            let vk = crate::preprocess::preprocess(&prog).unwrap().vk;
            tv.absorb_bytes(dom::VSO, &vk.to_bytes());
            let vc = crate::protocol3::verify_vs(
                sys.a_rom,
                sys.log_t,
                &input,
                &vs_proof_from_bytes(&p.vs_section).unwrap(),
                &mut tv,
            )
            .unwrap();
            for c in vc {
                let i = codes.iter().position(|&x| x == match c.poly {
                    mpoly::PolyId::Segment(cc) => cc,
                    _ => unreachable!(),
                }).unwrap();
                // convert [rinst, rcol] -> LSB-first [rcol, rinst]
                let s = sys.log_t as usize;
                let mut pt = c.point[s..].to_vec();
                pt.extend_from_slice(&c.point[..s]);
                let pt_k: Vec<mfield::K> = pt.iter().map(|&x| x.to_k().expect("claim point outside F128")).collect();
                let v_k = c.value.to_k().expect("claim value outside F128");
                claims.push((i, pt_k, v_k));
            }
        }
        for &(code, ref pt, v) in &tape_claims {
            let i = codes.iter().position(|&x| x == code).unwrap();
            claims.push((i, pt.clone(), v));
        }
        let mut bad = 0;
        for &(i, ref pt, v) in &claims {
            let tab: Vec<mfield::K> = comps[i].iter().map(|&b| mfield::K((b & 1) as u128)).collect();
            let got = mpoly::mle_eval(&tab, pt);
            assert_eq!(
                got, v,
                "claim on comp {} (code {}) does not match its table",
                i, codes[i]
            );
        }
        let _ = bad;
        // Isolated batch round-trip on fresh transcripts.
        use mpcs::mosaic::{prove_batch, verify_batch};
        let lens2: Vec<(u32, usize)> =
            extra.iter().map(|(c, b)| (*c, b.len().trailing_zeros() as usize)).collect();
        let (ml, _, l) = crate::pcs::mosaic_layout_for(sys.a_rom, sys.log_t, &lens2).unwrap();
        let g_bits = mpcs::mosaic::build_g(
            &ml,
            &comps.iter().map(|c| c.as_slice()).collect::<Vec<_>>(),
        );
        let mut canon: Vec<(usize, Vec<mfield::K>, mfield::K)> = claims.clone();
        canon.sort_by(|a, b| {
            let ka = (a.0, a.1.iter().map(|k| k.0.to_le_bytes()).collect::<Vec<_>>(), a.2 .0);
            let kb = (b.0, b.1.iter().map(|k| k.0.to_le_bytes()).collect::<Vec<_>>(), b.2 .0);
            ka.cmp(&kb)
        });
        let mut tp = Transcript::new("iso-batch");
        tp.absorb_bytes(dom::PCS, &[1u8; 32]);
        for (i, r, v) in &canon {
            tp.absorb_u32(dom::MOSAIC, *i as u32);
            tp.absorb_fields(dom::MOSAIC, r);
            tp.absorb_field(dom::MOSAIC, *v);
        }
        let bo = prove_batch(&mut tp, &ml, &g_bits, &canon);
        let mut tv = Transcript::new("iso-batch");
        tv.absorb_bytes(dom::PCS, &[1u8; 32]);
        for (i, r, v) in &canon {
            tv.absorb_u32(dom::MOSAIC, *i as u32);
            tv.absorb_fields(dom::MOSAIC, r);
            tv.absorb_field(dom::MOSAIC, *v);
        }
        verify_batch(&mut tv, &ml, &canon, &bo.round_msgs, bo.v_G).expect("iso batch verifies");
        eprintln!("iso batch OK at l={l}");
    }
}
