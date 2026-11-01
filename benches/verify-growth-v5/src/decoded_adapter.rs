// Generated benchmark-private adapter. Do not edit shared protocol files.
use mprove::c3::{C3Proof, C3_TRANSCRIPT, bind_c3_statement, stage_extra_lens, c3_from_bytes};
use mprove::memstages::{verify_tape, ShoutStage, TapeStageProof, ShoutStageProof, tape_stage_from_bytes, shout_stage_from_bytes};
use mprove::memwire256::{self as memwire, col_weights, StageClaim, TwistStageParams, TwistStageProof};
use mprove::memwire_stages256::{state_stage_from_bytes, state_stage_verify, shift_stage_from_bytes, shift_stage_verify, store_stage_from_bytes, store_stage_verify, StateStageProof, ShiftStageProof, StoreStageProof};
use mprove::protocol3::{verify_vs, vs_proof_from_bytes};
use mprove::wire::{Vk, SectionReader};
use mfield::tower256::F256;
use mhash::{dom, Transcript};
type MemField = F256;
const MEM_ZERO: F256 = F256::ZERO;
pub const SOURCE_SHA256: &str = "7c2a81e58e4354698495ed5c8da2e6dc0af76e56c880cf7966fe8f42d94bd8eb";
pub const ORIGINAL_VERIFIER_SHA256: &str = "fc51cf20bb3ece1e9a32c6a426af65887f84e7c4a1ece5da49cc3c0a26bcc2de";
fn mem_bool(b: bool) -> F256 { if b { F256::ONE } else { F256::ZERO } }

fn output_log_l2(output: &[u8]) -> Result<u32, String> {
    if output.len() > 1 << 20 {
        return Err("output exceeds the execution ABI limit".into());
    }
    Ok(output.len().max(1).next_power_of_two().trailing_zeros())
}

fn f_claim(c: &StageClaim) -> (u32, Vec<F256>, F256) {
    (
        c.code,
        c.point.iter().map(|&x| memwire::fk256(x)).collect(),
        memwire::fk256(c.value),
    )
}

fn col_claim(
    layout: &marith::layout::Layout,
    seg: marith::layout::SegId,
    col: u64,
    rho_j: &[MemField],
    value: MemField,
) -> (u32, Vec<F256>, F256) {
    for sc in layout.seg_subcubes() {
        if sc.id == Some(seg) && col >= sc.start && col < sc.start + (1u64 << sc.log_len) {
            let off = (col - sc.start) as usize;
            let mut pt: Vec<MemField> = (0..sc.log_len as usize)
                .map(|t| mem_bool(((off >> t) & 1) != 0))
                .collect();
            pt.extend(rho_j.iter().copied());
            return (
                seg.code(),
                pt.iter().map(|&x| memwire::fk256(x)).collect(),
                memwire::fk256(value),
            );
        }
    }
    panic!("column {col} outside {seg:?}");
}

struct Assembled {
    extra_codes: Vec<(u32, Vec<u8>)>,
    claims: Vec<(u32, Vec<F256>, F256)>,
    /// Î claims against cm_RAM0: (point [q ‖ r_low], value).
    iota: Vec<(Vec<MemField>, MemField)>,
}

fn assemble_claims(
    layout: &marith::layout::Layout,
    log_t: u32,
    a_rom: u32,
    entry_micro_pc: u32,
    regs_claims: &[StageClaim],
    ram_claims: &[StageClaim],
    ram_proof: &TwistStageProof,
    log_words: usize,
    tape_claims: &[(u32, Vec<F256>, F256)],
    state_rho: &[MemField],
    state_cols: &[(u32, MemField)],
    shift_r_o: &[MemField],
    shift_r_j: &[MemField],
    shift_rho: &[MemField],
    shift_y: MemField,
    shift_rs1v: MemField,
    shift_hlo: &[MemField],
    shift_hhi: &[MemField],
    store_rho: &[MemField],
    store_g: MemField,
    store_x: MemField,
    store_lb: &[MemField],
) -> Assembled {
    let t = 1usize << log_t;
    let a_rom = a_rom as usize;
    let mut claims: Vec<(u32, Vec<F256>, F256)> = Vec::new();
    claims.extend(tape_claims.iter().cloned());
    claims.extend(regs_claims.iter().map(f_claim));
    claims.extend(ram_claims.iter().map(f_claim));
    // state: 33 unit claims on IncState
    let inc_base = layout.col_base(marith::layout::SegId::IncState);
    for (k, val) in state_cols.iter() {
        claims.push(col_claim(
            layout,
            marith::layout::SegId::IncState,
            inc_base + a_rom as u64 + *k as u64,
            state_rho,
            *val,
        ));
    }
    // M0 INITIAL-STATE BINDING (EXACT — the designed M0 row of MMEM.md §2.4,
    // implemented after referee finding 1 @ rc7): row 0 of the trace has
    // pc = vk.entry_micro_pc, halted = 0, retired = 0. Verifier-folded unit
    // claims on the StateIn segment at the row-0 cycle point e_0 = 0^log_t —
    // the verifier derives every value from the vk (never from the proof),
    // and the mosaic batch pins the committed G's row 0 to them with no
    // error term (rides PCS rows 12–15). s1's state.bind_* ties StateIn to
    // the row's own pc/flags segments and the fetch/D3 argument chains rows,
    // so the execution itself — not just row 0 — starts at the entry point.
    // This is what makes vk.entry_micro_pc live: any proof whose witness
    // starts elsewhere (skip-to-halt, wrong/mid entry, computation-skipping
    // re-entry) fails the batch's round-0 sum check.
    let si_base = layout.col_base(marith::layout::SegId::StateIn);
    let zero_pt = vec![MEM_ZERO; log_t as usize];
    for i in 0..(a_rom + 33) {
        let v = if i < a_rom {
            mem_bool(((entry_micro_pc as u64 >> i) & 1) != 0)
        } else {
            MEM_ZERO // halted = 0, retired = 0 at row 0
        };
        claims.push(col_claim(
            layout,
            marith::layout::SegId::StateIn,
            si_base + i as u64,
            &zero_pt,
            v,
        ));
    }
    // shift: Y on ShiftOut; Rs1v direct (zero-source factor); 32 lanes.
    let mut ypt: Vec<MemField> = shift_r_o.to_vec();
    ypt.extend(shift_r_j.iter().copied());
    claims.push((
        marith::layout::SegId::ShiftOut.code(),
        ypt.iter().map(|&x| memwire::fk256(x)).collect(),
        memwire::fk256(shift_y),
    ));
    let mut xpt: Vec<MemField> = shift_rho[8..14].to_vec();
    xpt.extend(shift_rho[21..].iter().copied());
    claims.push((
        marith::layout::SegId::Rs1v.code(),
        xpt.iter().map(|&x| memwire::fk256(x)).collect(),
        memwire::fk256(shift_rs1v),
    ));
    let fetch_base = layout.col_base(marith::layout::SegId::Fetch);
    let hlo_base = fetch_base + 98 + 2 * a_rom as u64;
    let hhi_base = fetch_base + 114 + 2 * a_rom as u64;
    for (i, val) in shift_hlo.iter().enumerate() {
        claims.push(col_claim(
            layout,
            marith::layout::SegId::Fetch,
            hlo_base + i as u64,
            &shift_rho[21..],
            *val,
        ));
    }
    for (i, val) in shift_hhi.iter().enumerate() {
        claims.push(col_claim(
            layout,
            marith::layout::SegId::Fetch,
            hhi_base + i as u64,
            &shift_rho[21..],
            *val,
        ));
    }
    // store: X on StoreCopy; G on flags.store_en; 5 lowbits.
    let mut spt: Vec<MemField> = store_rho[2..9].to_vec();
    spt.extend(store_rho[12..].iter().copied());
    claims.push((
        marith::layout::SegId::StoreCopy.code(),
        spt.iter().map(|&x| memwire::fk256(x)).collect(),
        memwire::fk256(store_x),
    ));
    let flags_base = layout.col_base(marith::layout::SegId::Flags);
    claims.push(col_claim(
        layout,
        marith::layout::SegId::Flags,
        flags_base + memwire::FLAGS_STORE_EN as u64,
        &store_rho[12..],
        store_g,
    ));
    let lb_base = layout.col_base(marith::layout::SegId::LowBits);
    for (i, val) in store_lb.iter().enumerate() {
        claims.push(col_claim(
            layout,
            marith::layout::SegId::LowBits,
            lb_base + i as u64,
            &store_rho[12..],
            *val,
        ));
    }
    // Î claims (both sides derive them from the RAM proof struct).
    let iota: Vec<(Vec<MemField>, MemField)> = (0..=1)
        .map(|k| {
            let src = if k == 0 {
                &ram_proof.i2[0].rho
            } else {
                &ram_proof.i3.rho
            };
            let pt = &src[..log_words.min(memwire::RAM_A)];
            (
                [ram_proof.q.clone(), pt.to_vec()].concat(),
                ram_proof.ram0_iota[k],
            )
        })
        .collect();
    let _ = t;
    Assembled {
        extra_codes: Vec::new(),
        claims,
        iota,
    }
}

fn continuity_claims_to_pcs(
    claims: Vec<mprove::state_continuity::ComponentClaim>,
    log_t: u32,
    width: u32,
) -> Result<Vec<(u32, Vec<F256>, F256)>, String> {
    let columns = width.next_power_of_two().trailing_zeros() as usize;
    let rows = log_t as usize;
    let expected = [
        marith::layout::SegId::StateIn.code(),
        marith::layout::SegId::StateOut.code(),
    ];
    if claims.len() != expected.len() {
        return Err("state continuity must bind both committed segments".into());
    }
    claims
        .into_iter()
        .zip(expected)
        .map(|((code, point, value), want)| {
            if code != want || point.len() != rows + columns {
                return Err("state continuity component geometry".into());
            }
            let rotated = point[rows..]
                .iter()
                .chain(&point[..rows])
                .copied()
                .collect();
            Ok((code, rotated, value))
        })
        .collect()
}

fn state_section_from_bytes(
    bytes: &[u8],
    log_t: u32,
) -> Result<
    (
        StateStageProof,
        mprove::state_continuity::StateContinuityProof,
    ),
    String,
> {
    let mut sr = SectionReader::new(bytes);
    if sr.u32().map_err(|e| e.to_string())? != 1 {
        return Err("unsupported combined state section version".into());
    }
    let state = state_stage_from_bytes(sr.byte_blob().map_err(|e| e.to_string())?)?;
    let continuity = mprove::state_continuity::StateContinuityProof::from_bytes(
        sr.byte_blob().map_err(|e| e.to_string())?,
        log_t,
    )?;
    if !sr.done() {
        return Err("trailing combined state section bytes".into());
    }
    Ok((state, continuity))
}

pub(crate) fn tmark(label: &str) {
    use std::sync::Mutex;
    use std::time::Instant;
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    let now = Instant::now();
    if std::env::var("MAGNETAR_TIMING").is_ok() {
        let mut g = LAST.lock().unwrap();
        match *g {
            Some(t) => eprintln!(
                "[c3-timing] {:>16} {:>9.3} s",
                label,
                now.duration_since(t).as_secs_f64()
            ),
            None => eprintln!("[c3-timing] {:>16} {:>9} ", label, "start"),
        }
    }
    *LAST.lock().unwrap() = Some(now);
}
pub struct DecodedProof {
    envelope: C3Proof,
    vs: mspartan::VirtualProof,
    regs: TwistStageProof, ram: TwistStageProof, tape: TapeStageProof, scan: TwistStageProof,
    state: StateStageProof, continuity: mprove::state_continuity::StateContinuityProof,
    shift: ShiftStageProof, store: StoreStageProof, shout: ShoutStageProof,
    total: mprove::pcs::total::TotalPcsProof,
}
pub fn decode(vk: &Vk, output: &[u8], bytes: &[u8]) -> Result<DecodedProof, String> {
    vk.check_c3()?;
    let mut p = c3_from_bytes(bytes)?;
    p.log_l2 = output_log_l2(output)?;
    if p.log2_t > 24 { return Err("trace length out of supported range".into()); }
    let vs = vs_proof_from_bytes(&p.vs_section)?;
    let regs = memwire::twist_stage_from_bytes(&p.regs_section)?;
    let ram = memwire::twist_stage_from_bytes(&p.ram_section)?;
    let tape = tape_stage_from_bytes(&p.tape_section)?;
    let scan = memwire::twist_stage_from_bytes(&p.scan_section)?;
    let (state, continuity) = state_section_from_bytes(&p.state_section, p.log2_t)?;
    let shift = shift_stage_from_bytes(&p.shift_section)?;
    let store = store_stage_from_bytes(&p.store_section)?;
    let shout = shout_stage_from_bytes(&p.shout_section)?;
    let extra = stage_extra_lens(p.log2_t, p.log_l2, vk.log_rows_rom);
    let width = mvm::rom::RomRow::width_bits(vk.log_rows_rom);
    let rom_log = ((1usize << vk.log_rows_rom) * width.next_power_of_two()).max(1 << 13).trailing_zeros();
    let total = mprove::pcs::total::from_bytes(&p.mosaic_section, vk.log_rows_rom, p.log2_t, &extra, rom_log - 7, vk.log_words_ram - 1)?;
    Ok(DecodedProof { envelope: p, vs, regs, ram, tape, scan, state, continuity, shift, store, shout, total })
}
pub fn verify_decoded(
    vk: &Vk,
    input: &[u8; 32],
    output: &[u8],
    decoded: &DecodedProof,
    budget: Option<mprove::budget::CycleBudget>,
) -> Result<(), String> {
    if vk.flags & 1 != 1 {
        return Err("vk is not a Construction 3 key".into());
    }
    // Semantic vk gate BEFORE any layout/params construction (referee
    // finding 3 @ rc7): every out-of-range vk field is a clean Err, never
    // the layout.rs/params.rs asserts — corrupt keys cannot crash the
    // jailed verifier. Also pins cols_rom/security_bits so those bytes are
    // live in the key.
    vk.check_c3()?;
    let p = &decoded.envelope;
    if let Some(budget) = budget {
        budget.check_requested(p.requested_cycles)?;
        budget.check_retired(p.retired)?;
    }
    // log_l2 is not an on-wire field. Never bind the decoder's placeholder:
    // the canonical value comes from the full authenticated public output.
    let log_l2_public = output_log_l2(output)?;
    if p.log_l2 != log_l2_public { return Err("decoded output geometry differs".into()); }
    tmark("v_parse");
    if p.log2_t >= 32 || (1u64 << p.log2_t) < p.retired as u64 {
        return Err("retired out of range".into());
    }
    let log_t = p.log2_t;
    if log_t > 24 {
        return Err("trace length out of supported range".into());
    }
    let a_rom = vk.log_rows_rom;
    let cm_g: [u8; 32] = p
        .mosaic_section
        .get(..32)
        .ok_or("missing early cm_G")?
        .try_into()
        .unwrap();
    let mut ts = Transcript::new(C3_TRANSCRIPT);
    bind_c3_statement(
        &mut ts,
        vk,
        input,
        output,
        log_t,
        p.retired,
        p.requested_cycles,
        &cm_g,
    )?;
    let vs_proof = &decoded.vs;
    let claims = verify_vs(a_rom, log_t, input, &vs_proof, &mut ts)?;
    tmark("v_verify_vs");
    if std::env::var("MAGNETAR_MOSAIC_DEBUG").is_ok() {
        for c in claims.iter() {
            eprintln!(
                "VVS {:?} {} {}",
                c.poly,
                c.point.len(),
                c.value
                    .canonical_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
        }
    }
    let layout = marith::layout::Layout::new(a_rom, 30, log_t);
    let lt = log_t as usize;
    // TwistRegs.
    let regs_proof = &decoded.regs;
    let regs_params = TwistStageParams {
        a: memwire::REGS_A,
        d: memwire::REGS_D,
        n: lt,
        p: 2,
        log_words: 0,
        regs: true,
        inc_code: memwire::AUX_INC_REGS,
        prior_row_low: false,
    };
    let regs_codes = vec![
        marith::layout::SegId::Rs1v.code(),
        marith::layout::SegId::Rs2v.code(),
        marith::layout::SegId::Rdv.code(),
    ];
    let regs_claims = memwire::twist_stage_verify(&mut ts, &regs_params, &regs_codes, &regs_proof)
        .map_err(|e| format!("TwistRegs: {e}"))?;
    tmark("v_twist_regs");
    // TwistRam.
    let ram_proof = &decoded.ram;
    let log_words = vk.log_words_ram as usize;
    let ram_params = TwistStageParams {
        a: memwire::RAM_A,
        d: memwire::RAM_D,
        n: lt,
        p: 1,
        log_words,
        regs: false,
        inc_code: memwire::AUX_INC_RAM,
        prior_row_low: false,
    };
    let ram_codes = vec![
        marith::layout::SegId::RamR.code(),
        marith::layout::SegId::RamWv.code(),
    ];
    let ram_claims = memwire::twist_stage_verify(&mut ts, &ram_params, &ram_codes, &ram_proof)
        .map_err(|e| format!("TwistRam: {e}"))?;
    tmark("v_twist_ram");
    // TwistTape.
    let log_l2 = p.log_l2;
    let tape_spec = layout
        .segs
        .iter()
        .find(|s| s.id == marith::layout::SegId::Tape)
        .cloned()
        .unwrap();
    let tape_code = marith::layout::SegId::Tape.code();
    let tape_alloc = tape_spec.alloc.trailing_zeros() as usize;
    let tape_proof = &decoded.tape;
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
    tmark("v_tape");
    // ---- tape-scan (STAGE 4b) ----
    let scan_proof = &decoded.scan;
    let scan_params = memwire::TwistStageParams {
        a: 1,
        d: 1,
        n: log_t as usize,
        p: 1,
        log_words: 0,
        regs: false,
        inc_code: memwire::AUX_INC_SCAN,
        // the wrappers are (u low n, i high 6) — the prior claim cites
        // them as [r_j ‖ q] (the WIP-5 attempt failed only because it
        // split the point at len-6 instead of 6; scan@6 is the match).
        prior_row_low: true,
    };
    let scan_codes = vec![mprove::memstages::AUX_OFFW, mprove::memstages::AUX_OFFSW];
    let scan_claims = memwire::twist_stage_verify(&mut ts, &scan_params, &scan_codes, &scan_proof)
        .map_err(|e| format!("tape-scan: {e}"))?;
    tmark("v_scan");

    // TwistState.
    let (state_proof, continuity) = (&decoded.state, &decoded.continuity);
    let (state_rho, state_cols) = state_stage_verify(&mut ts, p.retired, 33, lt, &state_proof)
        .map_err(|e| format!("TwistState: {e}"))?;
    let state_width = a_rom + 33;
    let continuity_claims = mprove::state_continuity::verify(
        &mut ts,
        log_t,
        state_width,
        vk.entry_micro_pc as u128,
        &continuity,
    )
    .map_err(|e| format!("state continuity: {e}"))?;
    let continuity_claims = continuity_claims_to_pcs(continuity_claims, log_t, state_width)?;
    tmark("v_state");
    // RouterShift.
    let shift_proof = &decoded.shift;
    let sh =
        shift_stage_verify(&mut ts, lt, &shift_proof).map_err(|e| format!("RouterShift: {e}"))?;
    tmark("v_shift");
    // RouterStore: claim + points from the RAM stage's fresh claim.
    let (fq, fj) = ram_proof
        .fresh_pts
        .clone()
        .ok_or("RAM stage missing the fresh claim points")?;
    let wts = col_weights(&fq);

    let (_v, fbits) = ram_proof
        .fresh
        .clone()
        .ok_or("RAM stage missing the fresh claim")?;
    let mut fresh_compressed = MEM_ZERO;
    for c in 0..64 {
        fresh_compressed =
            fresh_compressed.add(wts[c].mul(fbits[c]));
    }
    let store_proof = &decoded.store;
    let st = store_stage_verify(&mut ts, &fq, &fj, fresh_compressed, lt, &store_proof)
        .map_err(|e| format!("RouterStore: {e}"))?;
    tmark("v_store");
    // Shout.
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
    let width = mvm::rom::RomRow::width_bits(a_rom) as u32;
    let shout_st = ShoutStage::new(log_t, a_rom, width);
    let shout_proof = &decoded.shout;
    let (shout_claims, rom_claims) = mprove::memstages::verify_shout(
        &shout_st,
        pc_spec.alloc.trailing_zeros() as usize,
        fetch_spec.alloc.trailing_zeros() as usize,
        marith::layout::SegId::Pc.code(),
        marith::layout::SegId::Fetch.code(),
        0,
        &shout_proof,
        &mut ts,
    )
    .map_err(|e| format!("Shout: {e}"))?;
    tmark("v_shout");
    // ---- identical claim assembly ----
    let asm = assemble_claims(
        &layout,
        log_t,
        a_rom,
        vk.entry_micro_pc,
        &regs_claims,
        &ram_claims,
        &ram_proof,
        log_words,
        &tape_claims,
        &state_rho,
        &state_cols,
        &sh.r_o,
        &sh.r_j,
        &sh.rho,
        sh.y_claim,
        sh.rs1v_claim,
        &sh.hlo_lanes,
        &sh.hhi_lanes,
        &st.rho,
        st.g_claim,
        st.x_claim,
        &st.lb,
    );
    let mut stage_claims = asm.claims.clone();
    stage_claims.extend(continuity_claims);
    stage_claims.extend(
        scan_claims
            .iter()
            .map(|c| {
                (
                    c.code,
                    c.point.iter().map(|&k| memwire::fk256(k)).collect(),
                    memwire::fk256(c.value),
                )
            })
            .collect::<Vec<(u32, Vec<F256>, F256)>>(),
    );
    stage_claims.extend(shout_claims);
    if std::env::var("MAGNETAR_MOSAIC_DEBUG").is_ok() {
        eprintln!("VDUMPTOTAL {} vs {}", claims.len(), stage_claims.len());
        for (c, pt, v) in stage_claims.iter() {
            eprintln!(
                "VDUMP {c} {} {}",
                pt.len(),
                v.canonical_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
        }
    }
    // PCS over segments + aux.
    tmark("v_assemble");
    let extra = stage_extra_lens(log_t, log_l2, a_rom);
    let rom_log = ((1usize << a_rom) * (width as usize).next_power_of_two())
        .max(1 << 13)
        .trailing_zeros() as u32;
    let rom_params_log = rom_log - 7;
    let (_, _, l) = mprove::pcs::mosaic_layout_for(a_rom, log_t, &extra)?;
    let ram0_params_log = vk.log_words_ram - 1;
    let iota_f: Vec<(Vec<F256>, F256)> = asm.iota.iter()
        .map(|(pt,v)| (pt.iter().map(|&x| memwire::fk256(x)).collect(), memwire::fk256(*v)))
        .collect();
    let total = &decoded.total;
    mprove::pcs::total::verify(a_rom, log_t, &extra, &claims, &stage_claims,
        mprove::pcs::total::ProgramClaims { claims: &rom_claims, root: vk.cm_rom,
            params_log_len: rom_params_log },
        mprove::pcs::total::ProgramClaims { claims: &iota_f, root: vk.cm_ram0,
            params_log_len: ram0_params_log }, &total, &mut ts)?;
    tmark("v_pcs_total");
    Ok(())
}
