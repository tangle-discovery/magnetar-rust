#[allow(clippy::too_many_arguments)]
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
    tmark("v_tape");
    // ---- tape-scan (STAGE 4b) ----
    let scan_proof = memwire::twist_stage_from_bytes(&p.scan_section)?;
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
    let scan_codes = vec![crate::memstages::AUX_OFFW, crate::memstages::AUX_OFFSW];
    let scan_claims = memwire::twist_stage_verify(&mut ts, &scan_params, &scan_codes, &scan_proof)
        .map_err(|e| format!("tape-scan: {e}"))?;
    tmark("v_scan");

    // TwistState.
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
