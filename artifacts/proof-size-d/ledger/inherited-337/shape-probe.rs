#![allow(dead_code,unused_imports,unused_variables)]
mod tape {
use mprove::memstages::*; use mfield::{K,tower256::F256}; use mhash::Transcript;
fn pubtab_positions(t: &PubTab) -> Vec<usize> {
    match t {
        PubTab::EqAt { positions, .. } | PubTab::EqAt256 { positions, .. } => positions.clone(),
        PubTab::DeltaZero { from, to } => (*from..*to).collect(),
        PubTab::Ones => Vec::new(),
        PubTab::BitsLinear { from, to } => (*from..*to).collect(),
        PubTab::Small { vars, .. } => vars.clone(),
        PubTab::LessThan { from, to, .. } => (*from..*to).collect(),
    }
}
fn sc_round_degs(
    spec_kinds: &[Vec<FacKind>],
    num_vars: usize,
    rom_cube_vars: usize,
    public_tabs: &[PubTab],
) -> Vec<usize> {
    let mut rdegs = vec![0usize; num_vars];
    let mut pi = 0usize;
    for prod in spec_kinds {
        let mut prod_deg = vec![0usize; num_vars];
        for k in prod {
            let pos: Vec<usize> = match k {
                FacKind::Base(_, p) => p.clone(),
                FacKind::Derived(p) => p.clone(),
                FacKind::Rom => (0..rom_cube_vars).collect(),
                FacKind::Public => {
                    let p = pubtab_positions(&public_tabs[pi]);
                    pi += 1;
                    p
                }
            };
            for &v in &pos {
                prod_deg[v] += 1;
            }
        }
        for (v, &pd) in prod_deg.iter().enumerate() {
            if pd > rdegs[v] {
                rdegs[v] = pd;
            }
        }
    }
    // degenerate rounds (no factor covers var r): the prover encodes the
    // constant univariate as [c, 0] (degree 1, zero head) — clamp to match.
    for d in rdegs.iter_mut() {
        *d = (*d).max(1);
    }
    rdegs
}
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
fn i0_delta_tab() -> Vec<K> {
    let mut v = vec![K::ZERO; 32];
    v[0] = K::ONE;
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
fn lt4_tab() -> Vec<K> {
    let mut v = vec![K::ZERO; 128];
    for j in 0..8usize {
        for l in 0..16usize {
            v[j | (l << 3)] = if j < l { K::ONE } else { K::ZERO };
        }
    }
    v
}

pub fn degrees(kinds: &[Vec<FacKind>], n: usize) -> Vec<usize> {
    sc_round_degs(kinds,n,n,&[])
}
pub fn rows(lt:usize,lq:usize,alloc:usize) -> Vec<Vec<usize>> {
    let st = TapeStage::new(lt as u32,lq as u32,1usize<<lq);
    let kinds=tape_sc_kinds(&st,alloc,9999);
    let mut tr=Transcript::new("ledger-d-shape-only");
    (0..9).map(|i| {
        let tabs=tape_sc_tabs(i,&st,alloc,1usize<<lq,&mut tr);
        let n=tape_sc_num_vars(i,&st,alloc);
        sc_round_degs(&kinds[i],n,n,&tabs)
    }).collect()
}
}
mod mem {
use mprove::memshape256::*;

fn round_degree(inst: &SumcheckInstance, v: usize) -> usize {
    let mut d = 0;
    for p in &inst.products {
        let mut deg = 0;
        for f in &p.factors {
            match f {
                Factor::Table(t) => deg += t.vars.contains(&v) as usize,
                Factor::Eq { tau, first_var } => {
                    deg += (*first_var..first_var + tau.len()).contains(&v) as usize
                }
                Factor::Const(_) => {}
            }
        }
        d = d.max(deg);
    }
    d
}
fn ph_expand(i: usize, a: usize, n: usize) -> TableFactor {
    TableFactor {
        id: i,
        vars: (0..a + n).collect(),
        vals: Vec::new(),
    }
}
fn ph_j(id: usize, a: usize, n: usize) -> TableFactor {
    TableFactor {
        id,
        vars: (a..a + n).collect(),
        vals: Vec::new(),
    }
}
pub(crate) fn i2_inst_v(a: usize, d: usize, n: usize, r_j: &[K], claim: K) -> SumcheckInstance {
    let mut fs = vec![Factor::Eq {
        tau: r_j.to_vec(),
        first_var: a,
    }];
    for i in 0..d {
        fs.push(Factor::Table(ph_expand(i, a, n)));
    }
    fs.push(Factor::Table(ph_expand(d, a, n)));
    SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    }
}
pub(crate) fn i3_inst_v(a: usize, d: usize, n: usize, r_j: &[K], claim: K) -> SumcheckInstance {
    let mut p1 = vec![Factor::Eq {
        tau: r_j.to_vec(),
        first_var: a,
    }];
    let mut p2 = p1.clone();
    for i in 0..d {
        p1.push(Factor::Table(ph_expand(i, a, n)));
        p2.push(Factor::Table(ph_expand(i, a, n)));
    }
    p1.push(Factor::Table(ph_expand(d, a, n)));
    p2.push(Factor::Table(ph_j(d + 1, a, n)));
    SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: p1 }, Product { factors: p2 }],
    }
}
pub(crate) fn i1_inst_v(a: usize, d: usize, n: usize, r_k: &[K], claim: K) -> SumcheckInstance {
    let mut fs = vec![Factor::Eq {
        tau: r_k.to_vec(),
        first_var: 0,
    }];
    for i in 0..d {
        fs.push(Factor::Table(ph_expand(i, a, n)));
    }
    fs.push(Factor::Table(ph_j(d, a, n)));
    fs.push(Factor::Table(ph_j(d + 1, a, n)));
    SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    }
}
fn bitbind_inst_v(a: usize, d: usize, n: usize, rho_cycle: &[K], claim: K) -> SumcheckInstance {
    let mut fs = vec![Factor::Eq {
        tau: rho_cycle.to_vec(),
        first_var: a,
    }];
    fs.push(Factor::Table(TableFactor {
        id: d,
        vars: (0..a).collect(),
        vals: Vec::new(),
    }));
    for i in 0..d {
        fs.push(Factor::Table(ph_expand(i, a, n)));
    }
    SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    }
}

pub fn rows(a:usize,d:usize,n:usize) -> Vec<Vec<usize>> {
    let r=vec![K::ZERO;n]; let k=vec![K::ZERO;a];
    [i2_inst_v(a,d,n,&r,K::ZERO),i3_inst_v(a,d,n,&r,K::ZERO),
     i1_inst_v(a,d,n,&k,K::ZERO),bitbind_inst_v(a,d,n,&r,K::ZERO)]
    .iter().map(|s|(0..s.num_vars).map(|v|round_degree(s,v)).collect()).collect()
}
pub fn degree(s: &SumcheckInstance) -> Vec<usize> {
    (0..s.num_vars).map(|v|round_degree(s,v)).collect()
}
}
mod router {
use mprove::memshape256::*;

fn ph(id: usize, vars: Vec<usize>) -> Factor {
    Factor::Table(TableFactor {
        id,
        vars,
        vals: Vec::new(),
    })
}
pub fn shift_stage_verify(n:usize)->Vec<usize>{ let r_o=vec![K::ZERO;6];let r_j=vec![K::ZERO;n];let fj=vec![K::ZERO;n];let claim=K::ZERO; let jj = 21;
    let inst = SumcheckInstance {
        num_vars: jj + n,
        claim: K::ZERO,
        products: vec![Product {
            factors: vec![
                ph(0, (8..15).chain(jj..jj + n).collect()),
                ph(1, (0..4).chain(jj..jj + n).collect()),
                ph(2, (4..8).chain(jj..jj + n).collect()),
                ph(3, (0..21).collect()),
                Factor::Eq {
                    tau: r_o.clone(),
                    first_var: 15,
                },
                Factor::Eq {
                    tau: r_j.clone(),
                    first_var: jj,
                },
            ],
        }],
    };
     super::mem::degree(&inst) }
pub fn store_stage_verify(n:usize)->Vec<usize>{ let r_o=vec![K::ZERO;6];let r_j=vec![K::ZERO;n];let fj=vec![K::ZERO;n];let claim=K::ZERO; let jj = 12;
    let inst = SumcheckInstance {
        num_vars: jj + n,
        claim,
        products: vec![Product {
            factors: vec![
                ph(0, (2..9).chain(jj..jj + n).collect()),
                ph(1, (jj..jj + n).collect()),
                ph(2, {
                    let mut v = vec![0usize];
                    v.extend(jj..jj + n);
                    v
                }),
                ph(3, {
                    let mut v = vec![1usize];
                    v.extend(jj..jj + n);
                    v
                }),
                ph(4, {
                    let mut v = vec![9usize];
                    v.extend(jj..jj + n);
                    v
                }),
                ph(5, {
                    let mut v = vec![10usize];
                    v.extend(jj..jj + n);
                    v
                }),
                ph(6, {
                    let mut v = vec![11usize];
                    v.extend(jj..jj + n);
                    v
                }),
                ph(7, (0..12).collect()),
                Factor::Eq {
                    tau: fj.to_vec(),
                    first_var: jj,
                },
            ],
        }],
    };
     super::mem::degree(&inst) }
}
mod shout {
use mprove::memstages::*; use mfield::{K,tower256::F256}; use mhash::{dom,Transcript}; use mprove::wire::{put_u32,SectionReader};
// ================= SHOUT: fetch -> ROM binding =================

/// The ROM bit table: rows x width_bits, row-major, zero-padded to a pow2
/// >= 2^13 (packing minimum). Shared by preprocess (cm_ROM) and the prover.
/// ROM bit table in the (m low, b high) layout: idx = m + (b << a_rom),
/// padded to a power-of-two length (packing minimum 2^13).
pub fn rom_bit_table(rom: &mvm::rom::Rom) -> Vec<u8> {
    let a = rom.a_rom as usize;
    let rows = rom.rows.len().max(1usize << a);
    let w = mvm::rom::RomRow::width_bits(rom.a_rom) as usize;
    let wp = w.next_power_of_two();
    let mut bits = vec![0u8; rows * wp];
    for (m, row) in rom.rows.iter().enumerate() {
        for (b, &bit) in row.to_bits(rom.a_rom).iter().enumerate() {
            bits[m + (b << a)] = bit;
        }
    }
    let min = 1usize << 13;
    let target = bits.len().next_power_of_two().max(min);
    bits.resize(target, 0);
    bits
}

/// The witness-side fetch line per cycle: width_bits bits from the Fetch
/// segment (cols [base, base+width)). Returns (fetch_bits, pc_bits).
pub fn shout_witness_bits(
    w_bits: &mspartan::WitnessBits,
    a_rom: u32,
    log_t: u32,
    pc_base: usize,
    fetch_base: usize,
) -> (Vec<u8>, Vec<u8>) {
    let t = 1usize << log_t;
    let w = mvm::rom::RomRow::width_bits(a_rom) as usize;
    let wp = w.next_power_of_two();
    let mut fb = vec![0u8; t * wp];
    let ap = (a_rom as usize).next_power_of_two();
    let mut pb = vec![0u8; t * ap];
    for u in 0..t {
        for b in 0..w {
            fb[u + (b << log_t as usize)] = w_bits.bit_padded(u, fetch_base + b) & 1;
        }
        for m in 0..a_rom as usize {
            pb[u + (m << log_t as usize)] = w_bits.bit_padded(u, pc_base + m) & 1;
        }
    }
    (fb, pb)
}

/// One-hot fetch placement: OHF(u, m) = 1 iff pc(u) == m.
/// Dense form (t·2^a_rom bytes) — tests/harnesses only; the prover uses
/// [`build_ohf_support`] (the t nonzeros, [w3-ohf]).
pub fn build_ohf(pc_bits: &[u8], a_rom: u32, log_t: u32) -> Vec<u8> {
    let t = 1usize << log_t as usize;
    let a = a_rom as usize;
    let mut ohf = vec![0u8; t * (1usize << a)];
    for u in 0..t {
        let mut m = 0usize;
        for i in 0..a {
            m |= (pc_bits[u + (i << log_t as usize)] as usize) << i;
        }
        ohf[u + (m << log_t as usize)] = 1;
    }
    ohf
}

/// [w3-ohf] The OHF table's NONZERO support (sparse source): exactly one
/// entry per u — own index u + (pc(u) << lt) — ascending. Same function
/// values as [`build_ohf`]'s dense table at O(t log t) time and 8·t bytes,
/// with no 2^a_rom factor anywhere (the dense table is the sha-scale
/// shout breaker: 51x/doubling, 2^29 B at the 2^17 point).
pub fn build_ohf_support(pc_bits: &[u8], a_rom: u32, log_t: u32) -> Vec<u64> {
    let t = 1usize << log_t as usize;
    let a = a_rom as usize;
    let mut sup = Vec::with_capacity(t);
    for u in 0..t {
        let mut m = 0usize;
        for i in 0..a {
            m |= (pc_bits[u + (i << log_t as usize)] as usize) << i;
        }
        sup.push((u + (m << log_t as usize)) as u64);
    }
    sup.sort_unstable();
    sup
}

// Source: Magnetar §4.4, pp22–25. d=1 (one full address component).
// Bits are committed before these draws. Collision and lookup terminal
// claims are discharged against the SAME OHF/Pc/Fetch/ROM commitments.
// No PF/Fy/Ry prover-derived factor is accepted without a consumer.
#[derive(Clone)]
pub struct ShoutStageProof {
    pub scs: Vec<ScProof>,
}

pub struct ShoutStage {
    pub lt: usize,
    pub la: usize,
    pub lw: usize,
}
impl ShoutStage {
    pub fn new(log_t: u32, a_rom: u32, width_bits: u32) -> Self {
        Self {
            lt: log_t as usize,
            la: a_rom as usize,
            lw: (width_bits as usize).next_power_of_two().trailing_zeros() as usize,
        }
    }
}

// Reuse the common compact engine, F256, MLE folds and wire codec. A local
// public factor carries its exact F256 table; the verifier evaluates only
// the small table or the closed equality/delta form, independent of T.
#[derive(Clone)]
enum ShoutPublic {
    Eq(Vec<F256>, Vec<usize>),
    Delta(Vec<usize>),
    Small(Vec<F256>, Vec<usize>),
    Linear(Vec<F256>, F256, Vec<usize>),
    Const(F256),
}
impl ShoutPublic {
    fn pos(&self) -> Vec<usize> {
        match self {
            Self::Eq(_, p) | Self::Delta(p) | Self::Small(_, p) | Self::Linear(_, _, p) => {
                p.clone()
            }
            Self::Const(_) => vec![],
        }
    }
    fn eval(&self, rho: &[F256]) -> F256 {
        match self {
            Self::Eq(pt, pos) => pos
                .iter()
                .zip(pt)
                .fold(F256::ONE, |v, (&p, &r)| v * (F256::ONE + r + rho[p])),
            Self::Delta(pos) => pos.iter().fold(F256::ONE, |v, &p| v * (F256::ONE + rho[p])),
            Self::Small(tab, pos) => {
                let mut t = tab.clone();
                let pt: Vec<_> = pos.iter().map(|&p| rho[p]).collect();
                mpoly::mle_bind_all256(&mut t, &pt);
                t[0]
            }
            Self::Linear(weights, offset, pos) => weights
                .iter()
                .zip(pos)
                .fold(*offset, |v, (&w, &p)| v + w * rho[p]),
            Self::Const(v) => *v,
        }
    }
    fn factor(&self) -> Factor {
        let pos = self.pos();
        let cf = match self {
            Self::Eq(pt, _) => tab256(mpoly::eq_table256(pt), pos.clone()),
            Self::Delta(_) => msumcheck::CFactor::sparse8(vec![0], pos.clone()),
            Self::Small(t, _) => tab256(t.clone(), pos.clone()),
            Self::Linear(weights, offset, _) => tab256(
                (0..1usize << pos.len())
                    .map(|m| {
                        weights.iter().enumerate().fold(*offset, |v, (i, &a)| {
                            if (m >> i) & 1 == 1 {
                                v + a
                            } else {
                                v
                            }
                        })
                    })
                    .collect(),
                pos.clone(),
            ),
            Self::Const(v) => msumcheck::CFactor::Const { v: *v },
        };
        // The shared verifier derives the degree from positions. Public
        // finals are checked below after replay, using their full F256 data.
        fac(FacKind::Derived(pos), cf)
    }
}
fn tab256(t: Vec<F256>, pos: Vec<usize>) -> msumcheck::CFactor {
    msumcheck::CFactor::Tab {
        src: std::sync::Arc::new(t),
        pos,
    }
}
struct ShoutSpec {
    materialize: bool,
    sc: ScSpec,
    publics: Vec<(usize, ShoutPublic)>,
}
impl ShoutSpec {
    fn new(n: usize, materialize: bool) -> Self {
        Self {
            materialize,
            sc: ScSpec {
                num_vars: n,
                claim: K::ZERO,
                domv: dom::SHOUT,
                products: vec![],
                public_tabs: vec![],
                drivers: vec![],
            },
            publics: vec![],
        }
    }
    fn product(&mut self, factors: Vec<Result<Factor, ShoutPublic>>) {
        let mut flat: usize = self.sc.products.iter().map(Vec::len).sum();
        let mut out = vec![];
        for f in factors {
            out.push(match f {
                Ok(f) => f,
                Err(p) => {
                    let f = if self.materialize {
                        p.factor()
                    } else {
                        fac(
                            FacKind::Derived(p.pos()),
                            msumcheck::CFactor::Const { v: F256::ZERO },
                        )
                    };
                    self.publics.push((flat, p));
                    f
                }
            });
            flat += 1;
        }
        self.sc.products.push(out);
    }
    fn verify(
        &self,
        p: &ScProof,
        ts: &mut Transcript,
    ) -> Result<Vec<(u32, Vec<F256>, F256)>, String> {
        let kinds: Vec<_> = self
            .sc
            .products
            .iter()
            .map(|p| p.iter().map(|f| f.kind.clone()).collect())
            .collect();
        let (rho, claims) = sc_verify(
            &kinds,
            self.sc.num_vars,
            self.sc.num_vars,
            F256::ZERO,
            dom::SHOUT,
            &[],
            p,
            ts,
            None,
        )?;
        for (i, tab) in &self.publics {
            if p.finals[*i] != tab.eval(&rho) {
                return Err("shout public F256 factor mismatch".into());
            }
        }
        Ok(claims)
    }
}
fn shout_point(n: usize, ts: &mut Transcript) -> Vec<F256> {
    (0..n).map(|_| ts.challenge_field256(dom::SHOUT)).collect()
}
fn shout_nonzero(ts: &mut Transcript) -> F256 {
    loop {
        let x = ts.challenge_field256(dom::SHOUT);
        if x != F256::ZERO {
            return x;
        }
    }
}
fn collision_points(la: usize, ts: &mut Transcript) -> (Vec<F256>, Vec<F256>, F256) {
    let mut r = vec![];
    let mut rp = vec![];
    let mut cprod = F256::ONE;
    for _ in 0..la {
        loop {
            let x = ts.challenge_field256(dom::SHOUT);
            let c = F256::ONE + x + x.square();
            if c != F256::ZERO {
                r.push(x);
                rp.push(x.square() * x * c.inv());
                cprod = cprod * c;
                break;
            }
        }
    }
    (r, rp, cprod)
}
fn collision_spec(
    st: &ShoutStage,
    a: Vec<F256>,
    ap: Vec<F256>,
    rho: Vec<F256>,
    c: F256,
) -> ShoutSpec {
    let mut s = ShoutSpec::new(st.lt, !a.is_empty());
    let eq = ShoutPublic::Eq(rho, pref(st.lt));
    let f = fac(FacKind::Base(AUX_OHF, pref(st.lt)), tab256(a, pref(st.lt)));
    let fp = fac(FacKind::Base(AUX_OHF, pref(st.lt)), tab256(ap, pref(st.lt)));
    s.product(vec![Err(eq.clone()), Ok(f.clone()), Ok(f.clone()), Ok(f)]);
    s.product(vec![Err(eq), Err(ShoutPublic::Const(c)), Ok(fp)]);
    s
}
fn collision_claims(
    mut cls: Vec<(u32, Vec<F256>, F256)>,
    r: &[F256],
    rp: &[F256],
) -> Vec<(u32, Vec<F256>, F256)> {
    // A(r,u) appears three times, A(r',u) once. Shared commitment checks
    // force repeated occurrences to have the SAME value at the SAME point.
    assert_eq!(cls.len(), 4);
    for (i, (_, pt, _)) in cls.iter_mut().enumerate() {
        pt.extend_from_slice(if i < 3 { r } else { rp });
    }
    cls
}
fn lookup_spec(
    st: &ShoutStage,
    pc_alloc: usize,
    fetch_alloc: usize,
    pc_code: u32,
    fetch_code: u32,
    alpha0: F256,
    alpha: &[F256],
    gamma: &[F256],
    rho: Vec<F256>,
    source: Option<(&[u8], &[u8], &[u64], &[u8])>,
) -> ShoutSpec {
    let (lt, la, lw) = (st.lt, st.la, st.lw);
    let cube = lt + la + lw;
    let up: Vec<_> = (0..lt).collect();
    let mp: Vec<_> = (lt..lt + la).collect();
    let bp: Vec<_> = (lt + la..cube).collect();
    let eq = ShoutPublic::Eq(rho, up.clone());
    let dm = ShoutPublic::Delta(mp.clone());
    let db = ShoutPublic::Delta(bp.clone());
    let pa: Vec<_> = (0..1usize << pc_alloc)
        .map(|i| alpha.get(i).copied().unwrap_or(F256::ZERO))
        .collect();
    let pc_pos: Vec<_> = up
        .iter()
        .copied()
        .chain(bp[..pc_alloc].iter().copied())
        .collect();
    let fetch_pos: Vec<_> = up.iter().copied().chain(bp.iter().copied()).collect();
    let rom_pos: Vec<_> = mp.iter().copied().chain(bp.iter().copied()).collect();
    let (fetch, pc, support, rom) = source.unwrap_or((&[], &[], &[], &[]));
    let bitfactor = |bits: &[u8], pos: Vec<usize>| {
        if source.is_some() {
            msumcheck::CFactor::tab8(bits, pos)
        } else {
            msumcheck::CFactor::Const { v: F256::ZERO }
        }
    };
    let oh = fac(
        FacKind::Base(AUX_OHF, (0..lt + la).collect()),
        msumcheck::CFactor::sparse8(support.to_vec(), (0..lt + la).collect()),
    );
    let pcbit = fac(
        FacKind::Base(
            pc_code,
            bp[..pc_alloc]
                .iter()
                .copied()
                .chain(up.iter().copied())
                .collect(),
        ),
        bitfactor(pc, pc_pos),
    );
    // Map the bit index before cycle variables into Mosaic segment order.
    let fpos: Vec<_> = bp.iter().copied().chain(up.iter().copied()).collect();
    let fbit = fac(FacKind::Base(fetch_code, fpos), bitfactor(fetch, fetch_pos));
    let rbit = fac(FacKind::Base(999, rom_pos.clone()), bitfactor(rom, rom_pos));
    let mut s = ShoutSpec::new(cube, source.is_some());
    s.product(vec![
        Err(eq.clone()),
        Ok(oh.clone()),
        Err(db.clone()),
        Err(ShoutPublic::Linear(alpha.to_vec(), alpha0, mp.clone())),
    ]);
    s.product(vec![
        Err(eq.clone()),
        Err(dm.clone()),
        Err(db),
        Err(ShoutPublic::Const(alpha0)),
    ]);
    s.product(vec![
        Err(eq.clone()),
        Err(dm.clone()),
        Ok(pcbit),
        Err(ShoutPublic::Small(pa, bp[..pc_alloc].to_vec())),
        Err(ShoutPublic::Delta(bp[pc_alloc..].to_vec())),
    ]);
    s.product(vec![
        Err(eq.clone()),
        Err(dm),
        Ok(fbit),
        Err(ShoutPublic::Small(gamma.to_vec(), bp.clone())),
    ]);
    s.product(vec![
        Err(eq),
        Ok(oh),
        Ok(rbit),
        Err(ShoutPublic::Small(gamma.to_vec(), bp)),
    ]);
    let _ = fetch_alloc;
    s
}
// Segment claims map [cycle,index] SC variables to [index,cycle] Mosaic variables.
pub fn seg_positions_public(lt: usize, alloc: usize) -> Vec<usize> {
    (lt..lt + alloc).chain(0..lt).collect()
}
fn geometry(st: &ShoutStage, pa: usize, fa: usize) -> Result<(), String> {
    if st.la == 0
        || st.la > 30
        || st.lt > 30
        || st.lw > 12
        || pa > st.lw
        || fa != st.lw
        || (1usize << pa) < st.la
    {
        return Err("shout invalid geometry".into());
    }
    Ok(())
}
pub fn prove_shout(
    st: &ShoutStage,
    fetch: &[u8],
    pc: &[u8],
    support: &[u64],
    rom: &[u8],
    fetch_code: u32,
    fetch_alloc: usize,
    pc_code: u32,
    pc_alloc: usize,
    ts: &mut Transcript,
) -> Result<
    (
        ShoutStageProof,
        Vec<(u32, Vec<F256>, F256)>,
        Vec<(Vec<F256>, F256)>,
    ),
    String,
> {
    geometry(st, pc_alloc, fetch_alloc)?;
    let t = 1usize << st.lt;
    if fetch.len() != t * (1usize << st.lw)
        || pc.len() != t * (1usize << pc_alloc)
        || rom.len() < (1usize << (st.la + st.lw))
        || fetch.iter().chain(pc).chain(rom).any(|&b| b > 1)
        || support.windows(2).any(|s| s[0] >= s[1])
        || support.iter().any(|&i| i >= (1u64 << (st.lt + st.la)))
    {
        return Err("shout malformed Boolean tables/support".into());
    }
    let (r, rp, c) = collision_points(st.la, ts);
    let rho = shout_point(st.lt, ts);
    let wr = mpoly::eq_table256(&r);
    let wp = mpoly::eq_table256(&rp);
    let mut a = vec![F256::ZERO; t];
    let mut ap = a.clone();
    for &idx in support {
        let u = (idx as usize) & (t - 1);
        let m = (idx as usize) >> st.lt;
        a[u] = a[u] + wr[m];
        ap[u] = ap[u] + wp[m];
    }
    let spec = collision_spec(st, a, ap, rho, c);
    let (collision, cls) = sc_prove(&spec.sc, None, ts);
    let mut claims = collision_claims(cls, &r, &rp);
    let alpha0 = shout_nonzero(ts);
    let alpha = shout_point(st.la, ts);
    let gamma = shout_point(1usize << st.lw, ts);
    let rho = shout_point(st.lt, ts);
    let spec = lookup_spec(
        st,
        pc_alloc,
        fetch_alloc,
        pc_code,
        fetch_code,
        alpha0,
        &alpha,
        &gamma,
        rho,
        Some((fetch, pc, support, &rom[..1usize << (st.la + st.lw)])),
    );
    let (lookup, cls) = sc_prove(&spec.sc, None, ts);
    let mut rom_claims = vec![];
    for (code, pt, v) in cls {
        if code == 999 {
            rom_claims.push((pt, v));
        } else {
            claims.push((code, pt, v));
        }
    }
    Ok((
        ShoutStageProof {
            scs: vec![collision, lookup],
        },
        claims,
        rom_claims,
    ))
}
pub fn verify_shout(
    st: &ShoutStage,
    pc_alloc: usize,
    fetch_alloc: usize,
    pc_code: u32,
    fetch_code: u32,
    _rom_log_len: usize,
    proof: &ShoutStageProof,
    ts: &mut Transcript,
) -> Result<(Vec<(u32, Vec<F256>, F256)>, Vec<(Vec<F256>, F256)>), String> {
    geometry(st, pc_alloc, fetch_alloc)?;
    if proof.scs.len() != 2 {
        return Err("shout: expected collision and combined lookup sumchecks".into());
    }
    let (r, rp, c) = collision_points(st.la, ts);
    let rho = shout_point(st.lt, ts);
    // Empty witness tables here: only kinds, positions and public factors
    // are needed to verify. No table has length proportional to the trace.
    let spec = collision_spec(st, vec![], vec![], rho, c);
    let cls = spec.verify(&proof.scs[0], ts)?;
    let mut claims = collision_claims(cls, &r, &rp);
    let alpha0 = shout_nonzero(ts);
    let alpha = shout_point(st.la, ts);
    let gamma = shout_point(1usize << st.lw, ts);
    let rho = shout_point(st.lt, ts);
    let spec = lookup_spec(
        st,
        pc_alloc,
        fetch_alloc,
        pc_code,
        fetch_code,
        alpha0,
        &alpha,
        &gamma,
        rho,
        None,
    );
    let cls = spec.verify(&proof.scs[1], ts)?;
    let mut rom_claims = vec![];
    for (code, pt, v) in cls {
        if code == 999 {
            rom_claims.push((pt, v));
        } else {
            claims.push((code, pt, v));
        }
    }
    Ok((claims, rom_claims))
}
pub fn shout_stage_to_bytes(p: &ShoutStageProof) -> Vec<u8> {
    let mut b = vec![];
    put_u32(&mut b, p.scs.len() as u32);
    for sc in &p.scs {
        let sub = sc_to_bytes(sc);
        put_u32(&mut b, sub.len() as u32);
        b.extend_from_slice(&sub);
    }
    b
}
pub fn shout_stage_from_bytes(bytes: &[u8]) -> Result<ShoutStageProof, String> {
    let mut sr = SectionReader::new(bytes);
    let n = sr.u32().map_err(|e| e.to_string())?;
    if n != 2 {
        return Err("shout: unsupported sumcheck count".into());
    }
    let mut scs = vec![];
    for _ in 0..n {
        let size = sr.u32().map_err(|e| e.to_string())? as usize;
        scs.push(sc_from_bytes(sr.take(size).map_err(|e| e.to_string())?)?);
    }
    if !sr.done() {
        return Err("shout trailing bytes".into());
    }
    Ok(ShoutStageProof { scs })
}
#[cfg(test)]
#[path = "shout_j_tests.rs"]
mod shout_j_tests;


pub fn rows(lt:usize,la:usize,lw:usize,pc_alloc:usize)->Vec<Vec<usize>> {
    let st=ShoutStage{lt,la,lw};
    let collision=collision_spec(&st,vec![],vec![],vec![F256::ZERO;lt],F256::ONE);
    let lookup=lookup_spec(&st,pc_alloc,lw,9997,9998,F256::ONE,
        &vec![F256::ONE;la],&vec![F256::ONE;1<<lw],vec![F256::ZERO;lt],None);
    [collision,lookup].iter().map(|s| {
        let kinds:Vec<_>=s.sc.products.iter().map(|p|p.iter().map(|f|f.kind.clone()).collect()).collect();
        super::tape::degrees(&kinds,s.sc.num_vars)
    }).collect()
}
}
fn main(){
    let args:Vec<usize>=std::env::args().skip(1).map(|v|v.parse().unwrap()).collect();
    let (lt,lq,ar,lw)=(args[0],args[1],args[2],args[3]);
    let layout=marith::layout::Layout::new(ar as u32,30,lt as u32);
    let seg=|id|layout.segs.iter().find(|s|s.id==id).unwrap().alloc.trailing_zeros() as usize;
    let alloc=seg(marith::layout::SegId::Tape);
    let pc_alloc=seg(marith::layout::SegId::Pc);
    let width=mvm::rom::RomRow::width_bits(ar as u32);
    let rom_log=(ar+width.next_power_of_two().trailing_zeros() as usize).max(13);
    let extra=mprove::c3::stage_extra_lens(lt as u32,lq as u32,ar as u32);
    let (ml,codes,l)=mprove::pcs::mosaic_layout_for(ar as u32,lt as u32,&extra).unwrap();
    let (dual,_,_)=mprove::protocol3::build_dual_relation(ar as u32,lt as u32).unwrap();
    println!("{{\"log_t\":{},\"log_output\":{},\"a_rom\":{},\"log_words_ram\":{},\"tape_alloc\":{},\"pc_alloc\":{},\"rom_width\":{},\"log_m\":{},\"mosaic_l\":{},\"component_count\":{},",lt,lq,ar,lw,alloc,pc_alloc,width,dual.log_m(),l,codes.len());
    println!("\"tape\":{:?},\"regs\":{:?},\"ram\":{:?},\"scan\":{:?},",tape::rows(lt,lq,alloc),mem::rows(6,2,lt),mem::rows(27,3,lt),mem::rows(1,1,lt));
    println!("\"shift\":{:?},\"store\":{:?},\"shout\":{:?},",router::shift_stage_verify(lt),router::store_stage_verify(lt),shout::rows(lt,ar,width.next_power_of_two().trailing_zeros() as usize,pc_alloc));
    print!("\"pcs\":[");
    for (i,n) in [l-7,rom_log-7,lw-1].iter().enumerate(){
        let p=mpcs::params::params_for_log_len(*n as u32);
        let ds:Vec<_>=p.dims.iter().map(|&(a,b)|vec![a,b]).collect();
        if i>0{print!(",");}
        print!("{{\"n\":{},\"dims\":{:?},\"partial_levels\":{},\"modeled_bytes\":{}}}",n,ds,mpcs::params::partial_levels(&p),mpcs::params::modeled_bytes_per_opening(&p));
    }
    println!("]}}");
}
