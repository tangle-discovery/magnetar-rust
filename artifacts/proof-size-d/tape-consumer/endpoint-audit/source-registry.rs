// Exact function extraction from 7a816239f4b8ff6c9ad4c972bbb1085772822aed; source SHA256 766396a3c09f7f57782058e5233cf68d71540e918fb0745405fd046788843a64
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

fn pow2_i_tab() -> Vec<K> {
    (0..32usize).map(|i| K(1u128 << i)).collect()
}

fn succ_delta_tab() -> Vec<K> {
    let mut v = vec![K::ZERO; 1024];
    for i in 0..31usize {
        v[i | ((i + 1) << 5)] = K::ONE;
    }
    v
}

fn corner_delta_tab(a: usize, b: usize) -> Vec<K> {
    let mut v = vec![K::ZERO; 1024];
    v[a | (b << 5)] = K::ONE;
    v
}

fn len_sel_tab(alloc: usize) -> Vec<K> {
    let mut v = vec![K::ZERO; 32 * (1usize << alloc)];
    for i in 0..4usize {
        v[i | ((64 + i) << 5)] = K::ONE;
    }
    v
}

fn len_zero_hi_tab(alloc: usize) -> Vec<K> {
    let mut v = vec![K::ZERO; 32 * (1usize << alloc)];
    for i in 4..32usize {
        v[i] = K::ONE;
    }
    v
}

fn lt4_tab() -> Vec<K> {
    let mut v = vec![K::ZERO; 128];
    for j in 0..8usize {
        for l in 0..16usize {
            v[j | (l << 3)] = if j < l { K::ONE } else { K::ZERO };
        }
    }
    v
}

fn j_bit_tab() -> Vec<K> {
    let mut v = vec![K::ZERO; 256];
    for j in 0..8usize {
        for i in 0..3usize {
            v[j | (i << 3)] = K(((j >> i) & 1) as u128);
        }
    }
    v
}

fn i0_delta_tab() -> Vec<K> {
    let mut v = vec![K::ZERO; 32];
    v[0] = K::ONE;
    v
}

fn pow2_64_tab() -> Vec<K> {
    (0..64usize).map(|i| K(1u128 << i)).collect()
}

fn i6_zero_tab() -> Vec<K> {
    vec![K::ONE, K::ZERO]
}

fn i6_32_tab() -> Vec<K> {
    let mut v = vec![K::ZERO; 64];
    v[32] = K::ONE;
    v
}
