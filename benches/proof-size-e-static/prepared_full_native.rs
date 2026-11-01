//! Copied as an example ONLY into the disposable owner-patch worktree.
//! Parse raw native full proofs and charge every byte, including all terminal
//! data. Baseline proofs are verified by the baseline CLI, prepared proofs by
//! the rehearsal CLI; the analyzer supports both grammars without a codec gain.
use mfield::tower256::F256;
use mpcs::evalarg::total::{self, Statement, TotalProof};
use mprove::{c3, pcs, static_opening::consumer::StaticPlan, wire::Vk};
use std::{fs, path::Path};

fn reduction(r: &pcs::total::BitTableReduction) -> usize {
    (r.batch.r_G.len() + 1 + 3*r.batch.round_msgs.len())*32 + r.rs.to_bytes().len()
}
fn main() { run().expect("full native static accounting"); }
fn run() -> Result<(), String> {
    let dir_arg = std::env::args().nth(1).ok_or("directory")?;
    let dir = Path::new(&dir_arg);
    let wire = fs::read(dir.join("proof.bin")).map_err(|e| e.to_string())?;
    let key = fs::read(dir.join("vk.bin")).map_err(|e| e.to_string())?;
    let public = fs::read(dir.join("public.json")).map_err(|e| e.to_string())?;
    let vk = Vk::from_bytes(&key).map_err(|e| e.to_string())?;
    let mut p = c3::c3_from_bytes(&wire)?;
    let pj = mprove::wire::PublicJson::from_json(std::str::from_utf8(&public).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let output = mprove::audit::decode_hex(&pj.output_hex).ok_or("output hex")?;
    let extra = c3::stage_extra_lens(p.log2_t, output.len().max(1).next_power_of_two().trailing_zeros(), vk.log_rows_rom);
    let (_, _, l) = pcs::mosaic_layout_for(vk.log_rows_rom, p.log2_t, &extra)?;
    let plan = StaticPlan::from_vk(&vk, p.log2_t, output.len())?;
    let prepared = p.mosaic_section.get(32..40) == Some(b"MPC3S001".as_slice());
    let (ss, evaluation, disclosures, disclosure_meta, reduction_bytes): (Vec<Statement>, TotalProof, usize, usize, Vec<usize>) = if prepared {
        let proof = pcs::total::static_from_bytes(&p.mosaic_section, &plan)?;
        plan.clone().prepare(&proof.disclosures)?;
        let ss = plan.shapes(proof.witness.cm_g);
        let w = &proof.witness;
        let mut reductions = vec![(w.batch.r_G.len()+1+3*w.batch.round_msgs.len())*32+w.rs.to_bytes().len()];
        reductions.extend(proof.partial.iter().flatten().map(reduction));
        let full = usize::from(plan.is_direct(1)?) + usize::from(plan.is_direct(2)?);
        (ss, proof.evaluation, proof.disclosures.len(), 12+16*full, reductions)
    } else {
        let rom_n = (vk.log_rows_rom+vk.cols_rom.next_power_of_two().trailing_zeros()).max(13)-7;
        let ram_n = vk.log_words_ram-1;
        let proof = pcs::total::from_bytes(&p.mosaic_section, vk.log_rows_rom, p.log2_t, &extra, rom_n, ram_n)?;
        let ss: Vec<_> = [mpcs::params::params_for_log_len((l-7) as u32), mpcs::params::params_for_log_len_lagrange(rom_n), mpcs::params::params_for_log_len_lagrange(ram_n)]
            .into_iter().enumerate().map(|(i,params)| {
                let n=(params.dims[0].0+params.dims[0].1) as usize;
                Statement { label:i as u32, params, root:[0;32], point:vec![F256::ZERO;n], value:F256::ZERO }
            }).collect();
        let w=&proof.witness;
        let reductions=vec![(w.batch.r_G.len()+1+3*w.batch.round_msgs.len())*32+w.rs.to_bytes().len(), reduction(&proof.rom), reduction(&proof.ram0)];
        (ss, proof.evaluation, 0, 0, reductions)
    };
    let bb=total::byte_breakdown(&ss)?;
    let terminal=total::terminal_params(&ss)?;
    let joint=evaluation.to_bytes(&ss).ok_or("joint encode")?;
    assert_eq!(joint.len(), bb.total);
    let joint_start=40+disclosures+reduction_bytes.iter().sum::<usize>();
    assert_eq!(p.mosaic_section[joint_start..], joint);
    fs::write(dir.join("joint.bin"), &joint).map_err(|e| e.to_string())?;
    let source_rows: Vec<usize> = evaluation.top.iter().map(|o| o.rows.iter().map(|r|r.len()*16).sum()).collect();
    let source_paths: Vec<usize> = evaluation.top.iter().map(|o| o.paths.iter().map(|r|r.len()*32).sum()).collect();
    assert_eq!(source_rows.iter().sum::<usize>(),bb.source_rows);
    assert_eq!(source_paths.iter().sum::<usize>(),bb.source_paths);
    let term=&evaluation.terminal;
    let terminal_rows:usize=term.rows.iter().flatten().map(|r|r.len()*16).sum();
    let terminal_paths:usize=term.paths.iter().flatten().map(|r|r.len()*32).sum();
    let terminal_roots=term.roots.len()*32;
    let terminal_rounds=term.rounds.len()*96;
    let terminal_bottom=term.terminal.len()*32;
    assert_eq!(terminal_roots+terminal_rows+terminal_paths+terminal_rounds+terminal_bottom+32,bb.terminal);
    assert_eq!(term.to_bytes(&terminal).len(),bb.terminal);
    let mut mosaic=vec![("cm_G_and_version",40),("disclosure_codewords",disclosures-disclosure_meta),("disclosure_metadata",disclosure_meta),("reductions",reduction_bytes.iter().sum()),
        ("joint_framing",bb.framing),("source_codeword_rows",bb.source_rows),("source_authentication_paths",bb.source_paths),("joint_rounds",bb.joint_rounds),("joint_value",bb.joint_value),
        ("terminal_roots",terminal_roots),("terminal_codeword_rows",terminal_rows),("terminal_authentication_paths",terminal_paths),("terminal_rounds",terminal_rounds),("terminal_bottom_vector",terminal_bottom),("terminal_w",32),("dictionary",0)];
    assert_eq!(mosaic.iter().map(|(_,n)|n).sum::<usize>(),p.mosaic_section.len());
    let sections=vec![("VS",p.vs_section.len()),("registers",p.regs_section.len()),("RAM",p.ram_section.len()),("tape",p.tape_section.len()),("scan",p.scan_section.len()),("state",p.state_section.len()),("shift",p.shift_section.len()),("store",p.store_section.len()),("Shout",p.shout_section.len()),("Mosaic",p.mosaic_section.len())];
    assert_eq!(60+4+sections.iter().map(|(_,n)|n).sum::<usize>(),wire.len());
    let object=|rows:&[(&str,usize)]| rows.iter().map(|(k,n)|format!("\"{k}\":{n}")).collect::<Vec<_>>().join(",");
    let dims=|s:&[(u32,u32)]|format!("[{}]",s.iter().map(|(m,n)|format!("[{m},{n}]")).collect::<Vec<_>>().join(","));
    let source_dims=ss.iter().map(|s|dims(&s.params.dims)).collect::<Vec<_>>().join(",");
    let report=format!("{{\"prepared\":{prepared},\"proof_bytes\":{},\"key_bytes\":{},\"public_bytes\":{},\"framing\":60,\"request_bytes\":4,\"trace_rows\":{},\"packed_g_log\":{},\"retired\":{},\"requested_cycles\":{},\"sections\":{{{}}},\"mosaic\":{{{}}},\"source_dims\":[{source_dims}],\"source_rows\":{source_rows:?},\"source_paths\":{source_paths:?},\"reduction_bytes\":{reduction_bytes:?},\"terminal_dims\":{},\"evaluation_arguments\":1,\"queries\":149,\"log_inv_rate\":3,\"established_bits\":0}}\n",
        wire.len(),key.len(),public.len(),1u64<<p.log2_t,l-7,p.retired,p.requested_cycles,object(&sections),object(&mosaic),dims(&terminal.dims));
    fs::write(dir.join("account.json"),report).map_err(|e|e.to_string())?;
    // Corrupt an actual bottom-vector element while retaining all other bytes.
    let end=p.mosaic_section.len(); p.mosaic_section[end-64]^=1;
    fs::write(dir.join("modified-terminal.bin"),c3::c3_to_bytes(&p)).map_err(|e|e.to_string())?;
    let mut wrong=vk.clone(); wrong.cm_rom[0]^=1;
    fs::write(dir.join("modified-rom-key.bin"),wrong.to_bytes()).map_err(|e|e.to_string())?;
    let mut wrong=vk.clone(); wrong.cm_ram0[0]^=1;
    fs::write(dir.join("modified-ram0-key.bin"),wrong.to_bytes()).map_err(|e|e.to_string())?;
    if prepared {
        p=c3::c3_from_bytes(&wire)?;
        p.mosaic_section[40+12+16]^=1;
        fs::write(dir.join("modified-disclosure.bin"),c3::c3_to_bytes(&p)).map_err(|e|e.to_string())?;
        p=c3::c3_from_bytes(&wire)?; p.mosaic_section[40+8]^=1;
        fs::write(dir.join("modified-prefix.bin"),c3::c3_to_bytes(&p)).map_err(|e|e.to_string())?;
    }
    mosaic.clear();
    println!("PREPARED_FULL_NATIVE_CONSERVATION_PASS prepared={prepared} proof={} key={} public={} one_argument=1", wire.len(),key.len(),public.len());
    Ok(())
}
