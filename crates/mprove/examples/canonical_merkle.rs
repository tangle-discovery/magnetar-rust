//! Native whole-proof diagnostic for the isolated canonical Merkle codec.
//! Usage: canonical_merkle DIR (DIR has proof.bin, vk.bin and public.json).
//! Emits an alternative container and verifies its exact native expansion.
//! Integration into the production codec remains the parent owner's decision.
use mfield::tower256::F256;
use mpcs::evalarg::total::{self, Statement};
use mprove::{
    c3, pcs_merkle_codec as codec,
    wire::{PublicJson, Vk},
};
use std::{fs, path::Path};

fn main() {
    run().expect("canonical Merkle native diagnostic");
}
fn run() -> Result<(), String> {
    let directory = std::env::args()
        .nth(1)
        .ok_or("expected artifact directory")?;
    let dir = Path::new(&directory);
    let native = fs::read(dir.join("proof.bin")).map_err(|e| e.to_string())?;
    let key = fs::read(dir.join("vk.bin")).map_err(|e| e.to_string())?;
    let public = fs::read_to_string(dir.join("public.json")).map_err(|e| e.to_string())?;
    let vk = Vk::from_bytes(&key).map_err(|e| e.to_string())?;
    vk.check_c3()?;
    let pj = PublicJson::from_json(&public).map_err(|e| e.to_string())?;
    let input: [u8; 32] = mprove::audit::decode_hex(&pj.input_hex)
        .ok_or("input hex")?
        .try_into()
        .map_err(|_| "input length")?;
    let output = mprove::audit::decode_hex(&pj.output_hex).ok_or("output hex")?;
    let mut p = c3::c3_from_bytes(&native)?;
    let request = p.requested_cycles as u64;
    c3::verify_c3_for_cycles(&vk, &input, &output, &native, request)?;
    let extra = c3::stage_extra_lens(
        p.log2_t,
        output.len().max(1).next_power_of_two().trailing_zeros(),
        vk.log_rows_rom,
    );
    let (_, _, l) = mprove::pcs::mosaic_layout_for(vk.log_rows_rom, p.log2_t, &extra)?;
    let rom_n = ((1usize << vk.log_rows_rom) * (vk.cols_rom as usize).next_power_of_two())
        .max(1 << 13)
        .trailing_zeros()
        - 7;
    let ram_n = vk.log_words_ram - 1;
    let params = [
        mpcs::params::params_for_log_len((l - 7) as u32),
        mpcs::params::params_for_log_len_lagrange(rom_n),
        mpcs::params::params_for_log_len_lagrange(ram_n),
    ];
    let ss: Vec<_> = params
        .into_iter()
        .enumerate()
        .map(|(i, params)| {
            let n = params.dims[0].0 + params.dims[0].1;
            Statement {
                label: i as u32,
                params,
                root: [0; 32],
                point: vec![F256::ZERO; n as usize],
                value: F256::ZERO,
            }
        })
        .collect();
    let reductions: Vec<_> = ss
        .iter()
        .map(|s| 7488 + 224 * (s.point.len() + 7))
        .collect();
    let joint_offset = 40 + reductions.iter().sum::<usize>();
    let joint = p.mosaic_section.get(joint_offset..).ok_or("joint offset")?;
    let (compact, account) = codec::encode_native(joint, &ss).ok_or("joint encode")?;
    let expanded = codec::decode_native(&compact, &ss).ok_or("joint decode")?;
    if expanded != joint {
        return Err("joint byte conservation".into());
    }
    let breakdown = total::byte_breakdown(&ss)?;
    let terminal_params = total::terminal_params(&ss)?;
    let evaluation = total::TotalProof::from_bytes(&expanded, &ss).ok_or("native decode")?;
    let terminal_rows: usize = evaluation
        .terminal
        .rows
        .iter()
        .flatten()
        .map(|r| r.len() * 16)
        .sum();
    let terminal_paths: usize = evaluation
        .terminal
        .paths
        .iter()
        .flatten()
        .map(|p| p.len() * 32)
        .sum();
    let terminal_roots = evaluation.terminal.roots.len() * 32;
    let terminal_rounds = evaluation.terminal.rounds.len() * 96;
    let terminal_bottom = evaluation.terminal.terminal.len() * 32;
    assert_eq!(
        terminal_roots + terminal_rows + terminal_paths + terminal_rounds + terminal_bottom + 32,
        breakdown.terminal
    );
    assert_eq!(
        evaluation.terminal.to_bytes(&terminal_params).len(),
        breakdown.terminal
    );
    let before_mosaic = p.mosaic_section.len();
    p.mosaic_section.truncate(joint_offset);
    p.mosaic_section.extend_from_slice(&compact);
    let compact_full = c3::c3_to_bytes(&p);
    fs::write(dir.join("proof.dictionary.bin"), &compact_full).map_err(|e| e.to_string())?;
    fs::write(dir.join("joint.dictionary.bin"), &compact).map_err(|e| e.to_string())?;
    fs::write(dir.join("joint.native.bin"), &expanded).map_err(|e| e.to_string())?;
    // Restore through exactly the proposed outer-codec seam and verify as usual.
    p.mosaic_section.truncate(joint_offset);
    p.mosaic_section.extend_from_slice(&expanded);
    let restored = c3::c3_to_bytes(&p);
    assert_eq!(restored, native);
    c3::verify_c3_for_cycles(&vk, &input, &output, &restored, request)?;
    let mut bad = restored.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(c3::verify_c3_for_cycles(&vk, &input, &output, &bad, request).is_err());
    let mut wrong_output = output.clone();
    if wrong_output.is_empty() {
        wrong_output.push(1);
    } else {
        wrong_output[0] ^= 1;
    }
    assert!(c3::verify_c3_for_cycles(&vk, &input, &wrong_output, &restored, request).is_err());
    let mut wrong_key = Vk::from_bytes(&key).map_err(|e| e.to_string())?;
    wrong_key.cm_rom[0] ^= 1;
    assert!(c3::verify_c3_for_cycles(&wrong_key, &input, &output, &restored, request).is_err());
    assert!(c3::verify_c3_for_cycles(&vk, &input, &output, &restored, request + 1).is_err());
    // The file is an experimental dictionary container; the unchanged native
    // verifier must reject it until its owner explicitly integrates the seam.
    assert!(c3::verify_c3_for_cycles(&vk, &input, &output, &compact_full, request).is_err());
    let sections = [
        ("VS", p.vs_section.len()),
        ("registers", p.regs_section.len()),
        ("RAM", p.ram_section.len()),
        ("tape", p.tape_section.len()),
        ("scan", p.scan_section.len()),
        ("state", p.state_section.len()),
        ("shift", p.shift_section.len()),
        ("store", p.store_section.len()),
        ("Shout", p.shout_section.len()),
    ];
    let before_sum = 60 + 4 + sections.iter().map(|(_, n)| *n).sum::<usize>() + before_mosaic;
    let after_mosaic = joint_offset + compact.len();
    let after_sum = 60 + 4 + sections.iter().map(|(_, n)| *n).sum::<usize>() + after_mosaic;
    assert_eq!(before_sum, native.len());
    assert_eq!(after_sum, compact_full.len());
    let row_json = sections
        .iter()
        .map(|(name, n)| format!("{{\"name\":\"{name}\",\"before\":{n},\"after\":{n}}}"))
        .collect::<Vec<_>>()
        .join(",");
    let source_dims = ss.iter().map(|s| {
        let (mu,nu) = s.params.dims[0]; format!("[{mu},{nu}]")
    }).collect::<Vec<_>>().join(",");
    let terminal_dims = terminal_params.dims.iter().map(|(mu,nu)|
        format!("[{mu},{nu}]")
    ).collect::<Vec<_>>().join(",");
    let report = format!(concat!("{{\"scope\":\"lossless alternate codec, parent integration pending\",",
        "\"before_bytes\":{},\"after_bytes\":{},\"vk_bytes_before\":{},\"vk_bytes_after\":{},\"public_bytes_before\":{},\"public_bytes_after\":{},",
        "\"framing\":60,\"requested_cycles_bytes\":4,\"sections\":[{},{{\"name\":\"Mosaic\",\"before\":{},\"after\":{}}}],",
        "\"mosaic_framing\":40,\"reduction_bytes\":{:?},\"joint_native_bytes\":{},\"joint_encoded_bytes\":{},",
        "\"joint_source_rows\":{},\"joint_source_paths\":{},\"joint_rounds\":{},\"joint_value\":{},\"joint_framing\":{},",
        "\"terminal_roots\":{},\"terminal_codeword_rows\":{},\"terminal_paths\":{},\"terminal_rounds\":{},\"terminal_bottom_vector\":{},\"terminal_w\":32,",
        "\"codec_literal\":{},\"codec_dictionary\":{},\"codec_indices\":{},\"codec_framing\":{},",
        "\"codec_index_bits\":{},\"codec_padding_bits\":{},\"source_dims\":[{}],\"terminal_dims\":[{}],\"queries\":149,\"log_inv_rate\":3,",
        "\"native_paths\":{},\"retired\":{},\"trace_rows\":{},\"requested_cycles\":{},\"native_controls\":\"PASS\"}}\n"),
        native.len(),compact_full.len(),key.len(),key.len(),public.len(),public.len(),row_json,before_mosaic,after_mosaic,reductions,
        account.native_bytes,account.encoded_bytes,breakdown.source_rows,breakdown.source_paths,breakdown.joint_rounds,breakdown.joint_value,breakdown.framing,
        terminal_roots,terminal_rows,terminal_paths,terminal_rounds,terminal_bottom,account.literal_bytes,account.dictionary_bytes,account.index_bytes,account.framing_bytes,
        account.index_bits,account.index_padding_bits,source_dims,terminal_dims,
        account.native_path_bytes,p.retired,1u64<<p.log2_t,request);
    fs::write(dir.join("codec-accounting.json"), &report).map_err(|e| e.to_string())?;
    println!("CANONICAL_NATIVE_PASS {} -> {} bytes; key={} public={} bytes; one total argument, exact native expansion",native.len(),compact_full.len(),key.len(),public.len());
    Ok(())
}
