
/// The factor-kind skeletons of the nine tape sumchecks, in wire order:
/// S1v, S1c, S1t, S2n, S3n, S4b, S4c, S6', S7.
/// Public tables are built by the verifier in the same flattened order.
fn tape_sc_kinds(st: &TapeStage, tape_alloc: usize, tape_code: u32) -> Vec<Vec<Vec<FacKind>>> {
    fn e() -> FacKind {
        FacKind::Public
    }
    let ui: Vec<usize> = (0..st.lt).chain(st.lt..st.lt + 5).collect();
    let ui2: Vec<usize> = (0..st.lt).chain(st.lt + 5..st.lt + 10).collect();
    let s1t_cube = st.lt + 5 + tape_alloc;
    let ipos = st.lt + 3;
    let s4c_off: Vec<usize> = (0..st.lt).chain(ipos..ipos + 5).collect();
    let s4c_cj: Vec<usize> = (0..st.lt)
        .chain(st.lt..st.lt + 3)
        .chain(ipos..ipos + 5)
        .collect();
    let s4c_cj2: Vec<usize> = (0..st.lt)
        .chain(st.lt..st.lt + 3)
        .chain(ipos + 5..ipos + 10)
        .collect();
    // shared position vectors for S2n/S3n — [EQM driver 2026-10-22] q
    // binds FIRST: S2n cube (q: lq, j: 3, u: lt, l: 4); S3n cube
    // (q: lq, b: 3, j: 3, u: lt, l: 4). Must mirror prove_tape.
    let s2n_cube = st.lt + 7 + st.lq;
    let s3n_cube = s2n_cube + 3;
    let s2_jq = st.lq;
    let s2_ju = st.lq + 3;
    let s2_jl = st.lq + 3 + st.lt;
    let lh_ul: Vec<usize> = (s2_ju..s2_ju + st.lt).chain(s2_jl..s2n_cube).collect();
    // S3n u/l lanes shift past the b lane
    let lh_ul3: Vec<usize> = (st.lq + 6..st.lq + 6 + st.lt)
        .chain(st.lq + 6 + st.lt..s3n_cube)
        .collect();
    let lt4_jl3: Vec<usize> = (st.lq + 3..st.lq + 6)
        .chain(st.lq + 6 + st.lt..s3n_cube)
        .collect();
    let lt4_jl: Vec<usize> = (s2_jq..s2_jq + 3).chain(s2_jl..s2n_cube).collect();
    let q8_pos: Vec<usize> = (0..st.lq).chain(st.lq..st.lq + 3).collect();
    let pb8_pos: Vec<usize> = (st.lq + 6..st.lq + 6 + st.lt)
        .chain(st.lq..st.lq + 3)
        .chain(st.lq + 3..st.lq + 6)
        .collect();
    // S4b positions
    let s4b_cube = st.lt + 9;
    let kvars: Vec<usize> = (st.lt + 4..s4b_cube).collect();
    let s4b_off: Vec<usize> = (0..st.lt).chain(kvars.iter().copied()).collect();
    let s4b_cj: Vec<usize> = (0..st.lt)
        .chain(st.lt..st.lt + 3)
        .chain(kvars.iter().copied())
        .collect();
    let s4b_eqm: Vec<usize> = (0..st.lt)
        .chain(st.lt..st.lt + 3)
        .chain([st.lt + 3])
        .collect();
    let s4b_jb: Vec<usize> = (st.lt..st.lt + 3).chain(kvars.iter().copied()).collect();
    let mut s4b: Vec<Vec<FacKind>> = Vec::new();
    for k0 in 0..st.lq {
        s4b.push(vec![
            e(),
            e(),
            FacKind::Base(AUX_EQM + k0 as u32, s4b_eqm.clone()),
        ]);
        s4b.push(vec![e(), e(), e()]);
        s4b.push(vec![e(), e(), e()]);
    }
    s4b.push(vec![e(), e(), FacKind::Base(AUX_OFF, s4b_off.clone())]);
    s4b.push(vec![e(), e(), e()]);
    s4b.push(vec![e(), e(), FacKind::Base(AUX_CJ, s4b_cj.clone())]);
    let mut s2n_p1: Vec<FacKind> = vec![e(), FacKind::Base(AUX_LH, lh_ul.clone()), e()];
    let mut s3n_p1: Vec<FacKind> = vec![
        e(),
        e(),
        e(),
        FacKind::Base(AUX_LH, lh_ul3.clone()),
        e(),
        FacKind::Base(AUX_Q8, q8_pos),
    ];
    // [SOUNDNESS CORRECTION 2026-10-22, ledger 1e3b89f] P2 carries the
    // same eq(τ_q,q)·Π_k EQM_k q-router as P1 (was δ_0(q) — dishonest sum).
    let mut s3n_p2: Vec<FacKind> = vec![
        e(),
        e(),
        e(),
        FacKind::Base(AUX_LH, lh_ul3),
        e(),
        FacKind::Base(AUX_PB8, pb8_pos),
    ];
    for k in 0..st.lq {
        // S2n EQM_k pos (u, j, q_k)
        let pos2: Vec<usize> = (s2_ju..s2_ju + st.lt)
            .chain(s2_jq..s2_jq + 3)
            .chain([k])
            .collect();
        s2n_p1.push(FacKind::Base(AUX_EQM + k as u32, pos2));
        // S3n EQM_k pos (u, j, q_k) — u/j lanes shift past the b lane
        let pos3: Vec<usize> = (st.lq + 6..st.lq + 6 + st.lt)
            .chain(st.lq + 3..st.lq + 6)
            .chain([k])
            .collect();
        s3n_p1.push(FacKind::Base(AUX_EQM + k as u32, pos3.clone()));
        s3n_p2.push(FacKind::Base(AUX_EQM + k as u32, pos3));
    }
    vec![
        // S1v: value identity (u, i:5)
        vec![
            vec![e(), e(), FacKind::Base(AUX_OFF, ui.clone())],
            vec![e(), e(), FacKind::Base(AUX_LF5, ui.clone())],
            vec![e(), e(), FacKind::Base(AUX_OFFS, ui.clone())],
            vec![e(), e(), FacKind::Base(AUX_CL, ui.clone())],
        ],
        // S1c: carry chain (u, i:5, i':5)
        vec![
            vec![e(), e(), FacKind::Base(AUX_CL, ui2.clone())],
            vec![e(), e(), FacKind::Base(AUX_CL, ui.clone())],
            vec![
                e(),
                e(),
                FacKind::Base(AUX_OFF, ui.clone()),
                FacKind::Base(AUX_LF5, ui.clone()),
            ],
            vec![
                e(),
                e(),
                FacKind::Base(AUX_OFF, ui.clone()),
                FacKind::Base(AUX_CL, ui.clone()),
            ],
            vec![
                e(),
                e(),
                FacKind::Base(AUX_LF5, ui.clone()),
                FacKind::Base(AUX_CL, ui.clone()),
            ],
            vec![
                e(),
                e(),
                FacKind::Base(AUX_OFF, ui.clone()),
                FacKind::Base(AUX_CL, ui.clone()),
            ],
        ],
        // S1t: LF5 <-> trace tape segment (u, i:5, c:alloc)
        vec![
            vec![
                e(),
                e(),
                FacKind::Base(tape_code, (st.lt + 5..s1t_cube).chain(0..st.lt).collect()),
            ],
            vec![e(), e(), FacKind::Base(AUX_LF5, ui.clone())],
            vec![e(), e(), FacKind::Base(AUX_LF5, ui.clone())],
        ],
        // S2n: coverage (u, j:3, l:4, q:lq)
        vec![s2n_p1, vec![e(), e(), e()]],
        // S3n: routed byte (u, j:3, l:4, q:lq, b:3)
        vec![s3n_p1, s3n_p2],
        // S4b: EQM pin (u, j:3, qt:1, k:5)
        s4b,
        // S4c: carry chain of OFF + j (u, j:3, i:5, i':5)
        vec![
            vec![e(), e(), FacKind::Base(AUX_CJ, s4c_cj2)],
            vec![e(), e(), FacKind::Base(AUX_CJ, s4c_cj.clone())],
            vec![e(), e(), FacKind::Base(AUX_OFF, s4c_off.clone()), e()],
            vec![
                e(),
                e(),
                FacKind::Base(AUX_OFF, s4c_off.clone()),
                FacKind::Base(AUX_CJ, s4c_cj.clone()),
            ],
            vec![e(), e(), e(), FacKind::Base(AUX_CJ, s4c_cj.clone())],
            vec![
                e(),
                e(),
                FacKind::Base(AUX_OFF, s4c_off),
                FacKind::Base(AUX_CJ, s4c_cj),
            ],
        ],
        // S6' (u, l:4, i:5) — LH<->LF5 all-Base
        vec![
            vec![
                e(),
                e(),
                FacKind::Base(AUX_LH, pref(st.lt + 4)),
                FacKind::Base(AUX_LH, pref(st.lt + 4)),
            ],
            vec![e(), e(), FacKind::Base(AUX_LH, pref(st.lt + 4))],
            vec![e(), e(), FacKind::Base(AUX_LH, pref(st.lt + 4))],
            vec![e(), e(), e(), e()],
            vec![e(), e(), FacKind::Base(AUX_LH, pref(st.lt + 4)), e()],
            vec![
                e(),
                e(),
                e(),
                FacKind::Base(AUX_LF5, (0..st.lt).chain(st.lt + 4..st.lt + 9).collect()),
            ],
        ],
        // S7 (u, i:6) — 64-bit wrapper ties
        vec![
            vec![e(), e(), FacKind::Base(AUX_OFFW, pref(st.lt + 6))],
            vec![
                e(),
                e(),
                e(),
                FacKind::Base(AUX_OFF, (0..st.lt).chain(st.lt..st.lt + 5).collect()),
            ],
            vec![e(), e(), FacKind::Base(AUX_OFFW, pref(st.lt + 6))],
            vec![e(), e(), FacKind::Base(AUX_OFFSW, pref(st.lt + 6))],
            vec![
                e(),
                e(),
                e(),
                FacKind::Base(AUX_OFFS, (0..st.lt).chain(st.lt..st.lt + 5).collect()),
            ],
            vec![e(), e(), FacKind::Base(AUX_OFFSW, pref(st.lt + 6))],
        ],
    ]
}

/// Per-SC verifier shapes for the tape stage (RS-0 single source):
/// draws the transcript points for sum-check i and builds its public
/// tab list in product-factor order. Shared by verify_tape and the
/// schedule-pin test so sc_round_degs is computed from one source.
fn tape_sc_tabs(
    i: usize,
    st: &TapeStage,
    tape_alloc: usize,
    out_len: usize,
    ts: &mut Transcript,
) -> Vec<PubTab> {
    let lt = st.lt;
    let lq = st.lq;
    let s1t_cube = st.lt + 5 + tape_alloc;
    let s2n_cube = st.lt + 7 + lq;
    let s3n_cube = s2n_cube + 3;
    let s4b_cube = st.lt + 9;
    let s4c_cube = st.lt + 3 + 10;
    let pts: Vec<Vec<F256>> = match i {
        0 => vec![fresh_point256(lt, ts)],
        1 => vec![fresh_point256(lt + 10, ts)],
        2 => vec![fresh_point256(s1t_cube, ts)],
        3 => vec![fresh_point256(lq, ts)],
        4 => vec![
            fresh_point256(lt + 3, ts),
            fresh_point256(lq, ts),
            fresh_point256(3, ts),
        ],
        5 => vec![fresh_point256(s4b_cube, ts)],
        6 => vec![fresh_point256(s4c_cube, ts)],
        7 => vec![fresh_point256(lt, ts)],
        _ => vec![fresh_point256(lt, ts)],
    };
    let mut tabs: Vec<PubTab> = Vec::new();
    match i {
        0 => {
            // S1v: [eq_u, pow2_i] per product. pow2 = the 2^i VALUE
            // table — its MLE is the product form, NOT linear in the
            // bits, so it must be Small (BitsLinear is the
            // integer-value-of-bits table).
            let e = PubTab::EqAt256 {
                point: pts[0].clone(),
                positions: (0..lt).collect(),
            };
            let p = PubTab::Small {
                vars: (lt..lt + 5).collect(),
                table: pow2_i_tab(),
            };
            tabs = vec![
                e.clone(),
                p.clone(),
                e.clone(),
                p.clone(),
                e.clone(),
                p.clone(),
                e,
                p,
            ];
        }
        1 => {
            // S1c: [eq, dsucc/d00/d31b] in product order.
            let eq = PubTab::EqAt256 {
                point: pts[0].clone(),
                positions: (0..lt + 10).collect(),
            };
            let ic: Vec<usize> = (lt..lt + 5).chain(lt + 5..lt + 10).collect();
            let ds = PubTab::Small {
                vars: ic.clone(),
                table: succ_delta_tab(),
            };
            let d00 = PubTab::Small {
                vars: ic.clone(),
                table: corner_delta_tab(0, 0),
            };
            let d31 = PubTab::Small {
                vars: ic,
                table: corner_delta_tab(31, 31),
            };
            tabs = vec![
                eq.clone(),
                ds.clone(),
                eq.clone(),
                d00,
                eq.clone(),
                ds.clone(),
                eq.clone(),
                ds.clone(),
                eq.clone(),
                ds,
                eq,
                d31,
            ];
        }
        2 => {
            // S1t: [eq, ds] x2 + [eq, dz4].
            let eq = PubTab::EqAt256 {
                point: pts[0].clone(),
                positions: (0..s1t_cube).collect(),
            };
            let ic: Vec<usize> = (lt..lt + 5).chain(lt + 5..s1t_cube).collect();
            let ds = PubTab::Small {
                vars: ic.clone(),
                table: len_sel_tab(tape_alloc),
            };
            let dz = PubTab::Small {
                vars: ic,
                table: len_zero_hi_tab(tape_alloc),
            };
            tabs = vec![eq.clone(), ds.clone(), eq.clone(), ds, eq, dz];
        }
        3 => {
            // S2n: P1 [eq_q, lt4] + P2 [eq_q, dz(u,j,l), want]. Cube
            // (q: lq, j: 3, u: lt, l: 4) — q binds FIRST.
            let e = PubTab::EqAt256 {
                point: pts[0].clone(),
                positions: (0..lq).collect(),
            };
            let lt4 = PubTab::Small {
                vars: (lq..lq + 3).chain(lq + 3 + lt..lt + 7 + lq).collect(),
                table: lt4_tab(),
            };
            let want = PubTab::LessThan {
                from: 0,
                to: lq,
                bound: out_len,
            };
            tabs = vec![
                e.clone(),
                lt4,
                e,
                PubTab::DeltaZero {
                    from: lq,
                    to: lt + 7 + lq,
                },
                want,
            ];
        }
        4 => {
            // S3n: P1 [eq_uj, eq_q, eq_b, lt4] + P2 [eq_uj, eq_q, eq_b,
            // lt4] — P2's q-router is PUBLIC (eq(τ_q,q)); the Π EQM
            // factors are Base on both sides (ledger 1e3b89f). Cube
            // (q: lq, b: 3, j: 3, u: lt, l: 4).
            let euj = PubTab::EqAt256 {
                point: pts[0].clone(),
                positions: (lq + 6..lq + 6 + lt).chain(lq + 3..lq + 6).collect(),
            };
            let eq_q = PubTab::EqAt256 {
                point: pts[1].clone(),
                positions: (0..lq).collect(),
            };
            let eb = PubTab::EqAt256 {
                point: pts[2].clone(),
                positions: (lq..lq + 3).collect(),
            };
            let lt4 = PubTab::Small {
                vars: (lq + 3..lq + 6).chain(lq + 6 + lt..s3n_cube).collect(),
                table: lt4_tab(),
            };
            tabs = vec![
                euj.clone(),
                eq_q.clone(),
                eb.clone(),
                lt4.clone(),
                euj,
                eq_q,
                eb,
                lt4,
            ];
        }
        5 => {
            // S4b: per k0 the products are [eqt, dk0, EQM_k0(Base)],
            // [eqt, dk0, 1(Ones)], [eqt, dk0, qt(BitsLinear)]; then
            // [eqt, klt, OFF_k(Base)], [eqt, klt, jbit_k(Small over
            // (j:3, k:5))], [eqt, klt, CJ_k(Base)] — the flattened
            // public order must match tape_sc_kinds exactly.
            let eq = PubTab::EqAt256 {
                point: pts[0].clone(),
                positions: (0..s4b_cube).collect(),
            };
            let kv: Vec<usize> = (lt + 4..s4b_cube).collect();
            let qt = PubTab::BitsLinear {
                from: lt + 3,
                to: lt + 4,
            };
            for k0 in 0..lq {
                let dk0 = PubTab::Small {
                    vars: kv.clone(),
                    table: (0..32usize)
                        .map(|k| if k == k0 { K::ONE } else { K::ZERO })
                        .collect(),
                };
                tabs.push(eq.clone());
                tabs.push(dk0.clone());
                tabs.push(eq.clone());
                tabs.push(dk0.clone());
                tabs.push(PubTab::Ones);
                tabs.push(eq.clone());
                tabs.push(dk0);
                tabs.push(qt.clone());
            }
            let klt = PubTab::Small {
                vars: kv.clone(),
                table: (0..32usize)
                    .map(|k| if k < lq { K::ONE } else { K::ZERO })
                    .collect(),
            };
            let jb = PubTab::Small {
                vars: (lt..lt + 3).chain(kv.iter().copied()).collect(),
                table: j_bit_tab(),
            };
            tabs.push(eq.clone());
            tabs.push(klt.clone());
            tabs.push(eq.clone());
            tabs.push(klt.clone());
            tabs.push(jb);
            tabs.push(eq.clone());
            tabs.push(klt);
        }
        6 => {
            // S4c: [eq, dsucc]x4, [eq, d00], [eq, d31], [eq, jbit]x2.
            let eq = PubTab::EqAt256 {
                point: pts[0].clone(),
                positions: (0..s4c_cube).collect(),
            };
            let ipos = lt + 3;
            let ic: Vec<usize> = (ipos..ipos + 5).chain(ipos + 5..ipos + 10).collect();
            let ds = PubTab::Small {
                vars: ic.clone(),
                table: succ_delta_tab(),
            };
            let d00 = PubTab::Small {
                vars: ic.clone(),
                table: corner_delta_tab(0, 0),
            };
            let d31 = PubTab::Small {
                vars: ic,
                table: corner_delta_tab(31, 31),
            };
            let jb = PubTab::Small {
                vars: (lt..lt + 3).chain(ipos..ipos + 5).collect(),
                table: j_bit_tab(),
            };
            tabs = vec![
                eq.clone(),
                ds.clone(),
                eq.clone(),
                d00,
                eq.clone(),
                ds.clone(),
                jb.clone(),
                eq.clone(),
                ds.clone(),
                eq.clone(),
                ds,
                jb,
                eq,
                d31,
            ];
        }
        7 => {
            // S6' (u, l:4, i:5): p1-p5 = [eu, d0i, ...], p6 = [eu, dl, pow2].
            let cube = lt + 9;
            let eu = PubTab::EqAt256 {
                point: pts[0].clone(),
                positions: (0..lt).collect(),
            };
            let dl = PubTab::DeltaZero {
                from: lt,
                to: lt + 4,
            };
            let lv = PubTab::BitsLinear {
                from: lt,
                to: lt + 4,
            };
            let d0 = PubTab::Small {
                vars: (lt + 4..cube).collect(),
                table: i0_delta_tab(),
            };
            let p2 = PubTab::Small {
                vars: (lt + 4..cube).collect(),
                table: pow2_i_tab(),
            };
            // publics in product order: (eu,d0)x3, (eu,dl,d0,ones), (eu,d0,lv), (eu,dl,p2)
            tabs = vec![
                eu.clone(),
                d0.clone(),
                eu.clone(),
                d0.clone(),
                eu.clone(),
                d0.clone(),
                eu.clone(),
                dl.clone(),
                d0.clone(),
                PubTab::Ones,
                eu.clone(),
                d0,
                lv,
                eu,
                dl,
                p2,
            ];
        }
        _ => {
            // S7 (u, i:6): [eu, pow6] x4, [eu, pow6, d6] x2, [eu, d32] x2.
            let cube = lt + 6;
            let eu = PubTab::EqAt256 {
                point: pts[0].clone(),
                positions: (0..lt).collect(),
            };
            let p6 = PubTab::Small {
                vars: (lt..cube).collect(),
                table: pow2_64_tab(),
            };
            let d6 = PubTab::Small {
                vars: (lt + 5..cube).collect(),
                table: i6_zero_tab(),
            };
            let d32 = PubTab::Small {
                vars: (lt..cube).collect(),
                table: i6_32_tab(),
            };
            tabs = vec![
                eu.clone(),
                p6.clone(),
                eu.clone(),
                p6.clone(),
                d6.clone(),
                eu.clone(),
                d32.clone(),
                eu.clone(),
                p6.clone(),
                eu.clone(),
                p6,
                d6,
                eu,
                d32,
            ];
        }
    }
    tabs
}

/// Cube size of tape sum-check i (wire order: S1v, S1c, S1t, S2n,
/// S3n, S4b, S4c, S6', S7).
fn tape_sc_num_vars(i: usize, st: &TapeStage, tape_alloc: usize) -> usize {
    let lt = st.lt;
    let lq = st.lq;
    let s1t_cube = st.lt + 5 + tape_alloc;
    let s2n_cube = st.lt + 7 + lq;
    let s3n_cube = s2n_cube + 3;
    let s4b_cube = st.lt + 9;
    let s4c_cube = st.lt + 3 + 10;
    match i {
        0 => lt + 5,
        1 => lt + 10,
        2 => s1t_cube,
        3 => s2n_cube,
        4 => s3n_cube,
        5 => s4b_cube,
        6 => s4c_cube,
        7 => lt + 9,
        _ => lt + 6,
    }
}

/// Verifier: replay the whole stage. Returns the mosaic claims.
pub fn verify_tape(
    log_t: u32,
    log_l2: u32,
    out_len: usize,
    tape_code: u32,
    tape_alloc: usize,
    output: &[u8],
    proof: &TapeStageProof,
    ts: &mut Transcript,
) -> Result<Vec<(u32, Vec<F256>, F256)>, String> {
    let st = TapeStage::new(log_t, log_l2, out_len);
    let lt = st.lt;
    let lq = st.lq;
    if proof.scs.len() != 9 {
        return Err(format!("tape stage: {} sumchecks, want 9", proof.scs.len()));
    }
    let kinds = tape_sc_kinds(&st, tape_alloc, tape_code);
    let mut claims: Vec<(u32, Vec<F256>, F256)> = Vec::new();
    for (i, sc) in proof.scs.iter().enumerate() {
        // Draw the same points the prover drew, build the public tables.
        let tabs = tape_sc_tabs(i, &st, tape_alloc, out_len, ts);
        let num_vars = tape_sc_num_vars(i, &st, tape_alloc);
        let ki = kinds[i].clone();
        // Public factors count check.
        let npub: usize = ki
            .iter()
            .map(|p| p.iter().filter(|k| matches!(k, FacKind::Public)).count())
            .sum();
        if npub != tabs.len() {
            return Err(format!(
                "tape stage sc{i}: public tabs {} != {npub}",
                tabs.len()
            ));
        }
        let tape_map = None;
        let _ = tape_alloc;
        let (_, cls) = sc_verify(
            &ki,
            num_vars,
            num_vars,
            F256::ZERO,
            dom::TWIST,
            &tabs,
            sc,
            ts,
            tape_map,
        )
        .map_err(|e| format!("tape sc{i} ({num_vars} vars): {e}"))?;
        claims.extend(cls);
    }
    // D1: Q8 == public output at a random point.
    {
        let pt = fresh_point256(lq + 3, ts);
        let q8_mle = q8_public_mle256(output, log_l2, &pt);
        claims.push((AUX_Q8, pt, q8_mle));
    }
    // D2: OFF row 0 = 0.
    {
        let r5 = fresh_point256(5, ts);
        let mut full = vec![F256::ZERO; lt];
        full.extend_from_slice(&r5);
        claims.push((AUX_OFF, full, F256::ZERO));
    }
    // D3: OFFS last row = encoding of out_len.
    {
        let r5 = fresh_point256(5, ts);
        let mut val = F256::ZERO;
        for i in 0..32usize {
            val = val + mpoly::eq_eval256(&r5, i as u64) * F256::from_k(K((out_len as u128 >> i) & 1));
        }
        let mut full = vec![F256::ONE; lt];
        full.extend_from_slice(&r5);
        claims.push((AUX_OFFS, full, val));
    }
    // D4: PB8 == W tape bytes (paired claims, value from the proof).
    {
        let p = fresh_point256(lt + 6, ts);
        let mut pt_tape = Vec::with_capacity(lt + tape_alloc);
        pt_tape.extend_from_slice(&p[lt..]);
        for _ in 6..tape_alloc {
            pt_tape.push(F256::ZERO);
        }
        pt_tape.extend_from_slice(&p[..lt]);
        claims.push((AUX_PB8, p, proof.d4));
        claims.push((tape_code, pt_tape, proof.d4));
    }
    Ok(claims)
}
/// MLE of the padded public output byte-bits at a (q, b)-cube point.
pub fn q8_public_mle(output: &[u8], log_l2: u32, pt: &[K]) -> K {
    q8_public_mle256(output, log_l2, &embed_point(pt)).to_k().expect("embedded K point")
}

pub fn q8_public_mle256(output: &[u8], log_l2: u32, pt: &[F256]) -> F256 {
    let l2 = 1usize << log_l2;
pub fn fresh_point256(n: usize, ts: &mut Transcript) -> Vec<F256> {
    (0..n).map(|_| ts.challenge_field256(dom::TWIST)).collect()
}
