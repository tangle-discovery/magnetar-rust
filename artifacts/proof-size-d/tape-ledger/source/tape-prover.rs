
/// Prover side. `tape_bits` = the W tape-ALLOC component bit table
/// (idx = col + (u << alloc_vars), col in 0..128: bytes 0..64, len 64..68).
pub fn prove_tape(
    tt: &TapeTables,
    tape_code: u32,
    tape_alloc_vars: usize, // 7 for the 128-wide tape alloc
    tape_bits: &std::sync::Arc<msumcheck::BitTab>,
    ts: &mut Transcript,
) -> Result<(TapeStageProof, Vec<(u32, Vec<F256>, F256)>), String> {
    let st = TapeStage::new(tt.log_t, tt.log_l2, tt.out_len);
    let mut scs = Vec::new();
    let mut claims: Vec<(u32, Vec<F256>, F256)> = Vec::new();
    let mut d4_value = F256::ZERO;

    // ---- S1v: value identity OFF + LF + OFFS + R = 0 over (u, i:5) ----
    // All factors are committed bits or public: val(X) = sum_i 2^i X_i, so
    // sum_u eq_u*(valOFF + valLF + valOFFS + valCL) = 0 states, with the
    // S1c chain making CL the true carry vector, that
    // OFFS(u) = OFF(u) + len(u) AS INTEGERS (char 2: a+b = a xor b xor R).
    {
        let cube = st.lt + 5;
        let pu = fresh_point256(st.lt, ts);
        let eq_u = fac_eq256(FacKind::Public, pu, (0..st.lt).collect());
        let pow2 = fac_t(FacKind::Public, pow2_i_tab(), (st.lt..cube).collect());
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![
                vec![
                    eq_u.clone(),
                    pow2.clone(),
                    fac(
                        FacKind::Base(AUX_OFF, pref(cube)),
                        msumcheck::CFactor::tab8p(tt.bits[0].clone(), pref(cube)),
                    ),
                ],
                vec![
                    eq_u.clone(),
                    pow2.clone(),
                    fac(
                        FacKind::Base(AUX_LF5, pref(cube)),
                        msumcheck::CFactor::tab8p(tt.bits[2].clone(), pref(cube)),
                    ),
                ],
                vec![
                    eq_u.clone(),
                    pow2.clone(),
                    fac(
                        FacKind::Base(AUX_OFFS, pref(cube)),
                        msumcheck::CFactor::tab8p(tt.bits[1].clone(), pref(cube)),
                    ),
                ],
                vec![
                    eq_u.clone(),
                    pow2,
                    fac(
                        FacKind::Base(AUX_CL, pref(cube)),
                        msumcheck::CFactor::tab8p(tt.bits[3].clone(), pref(cube)),
                    ),
                ],
            ],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(
            &spec,
            tape_map_opt(scs.len(), tape_code, st.lt, st.lq, tape_alloc_vars),
            ts,
        );
        scs.push(scf);
        claims.extend(cls);
        crate::c3::tmark("tp:S1");
        crate::c3::rmark("tp:S1");
    }
    // ---- S1c: CL is the carry chain of OFF + len over (u, i:5, i':5) ----
    // successor-deltas keep every factor public or committed:
    //   [i'=i+1]*(CL(u,i') + OFF_i*LF_i + OFF_i*CL_i + LF_i*CL_i)
    // + [i=0=i']*CL(u,0) + [i=31=i']*OFF_31*CL_31  == 0
    // (len bits live only in LF5's low 4; LF_i = 0 for i>=4 is forced by S1t).
    {
        let cube = st.lt + 10;
        let pt = fresh_point256(cube, ts);
        let eqt = fac_eq256(FacKind::Public, pt, (0..cube).collect());
        let dsucc = fac_t(
            FacKind::Public,
            succ_delta_tab(),
            (st.lt..st.lt + 5).chain(st.lt + 5..st.lt + 10).collect(),
        );
        let d00 = fac_t(
            FacKind::Public,
            corner_delta_tab(0, 0),
            (st.lt..st.lt + 5).chain(st.lt + 5..st.lt + 10).collect(),
        );
        let d31 = fac_t(
            FacKind::Public,
            corner_delta_tab(31, 31),
            (st.lt..st.lt + 5).chain(st.lt + 5..st.lt + 10).collect(),
        );
        let pos_ui: Vec<usize> = (0..st.lt).chain(st.lt..st.lt + 5).collect();
        let pos_ui2: Vec<usize> = (0..st.lt).chain(st.lt + 5..st.lt + 10).collect();
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![
                vec![
                    eqt.clone(),
                    dsucc.clone(),
                    bexp(AUX_CL, &tt.bits[3], &pos_ui2, cube),
                ],
                vec![
                    eqt.clone(),
                    d00.clone(),
                    bexp(AUX_CL, &tt.bits[3], &pos_ui, cube),
                ],
                vec![
                    eqt.clone(),
                    dsucc.clone(),
                    bexp(AUX_OFF, &tt.bits[0], &pos_ui, cube),
                    bexp(AUX_LF5, &tt.bits[2], &pos_ui, cube),
                ],
                vec![
                    eqt.clone(),
                    dsucc.clone(),
                    bexp(AUX_OFF, &tt.bits[0], &pos_ui, cube),
                    bexp(AUX_CL, &tt.bits[3], &pos_ui, cube),
                ],
                vec![
                    eqt.clone(),
                    dsucc.clone(),
                    bexp(AUX_LF5, &tt.bits[2], &pos_ui, cube),
                    bexp(AUX_CL, &tt.bits[3], &pos_ui, cube),
                ],
                vec![
                    eqt,
                    d31.clone(),
                    bexp(AUX_OFF, &tt.bits[0], &pos_ui, cube),
                    bexp(AUX_CL, &tt.bits[3], &pos_ui, cube),
                ],
            ],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(
            &spec,
            tape_map_opt(scs.len(), tape_code, st.lt, st.lq, tape_alloc_vars),
            ts,
        );
        scs.push(scf);
        claims.extend(cls);
        crate::c3::tmark("tp:S1");
        crate::c3::rmark("tp:S1");
    }
    // ---- S1t: LF5 ties to the trace tape segment over (u, i:5, c:alloc) ----
    //   [c = 64+i]*(Tape(u,c) + LF5(u,i)) + [i>=4, c=0]*LF5(u,i) == 0
    // pins LF5's low 4 bits to the trace len columns and the rest to zero.
    {
        let cube = st.lt + 5 + tape_alloc_vars;
        let pt = fresh_point256(cube, ts);
        let eqt = fac_eq256(FacKind::Public, pt, (0..cube).collect());
        let ds = fac_t(
            FacKind::Public,
            len_sel_tab(tape_alloc_vars),
            (st.lt..st.lt + 5).chain(st.lt + 5..cube).collect(),
        );
        let dz4 = fac_t(
            FacKind::Public,
            len_zero_hi_tab(tape_alloc_vars),
            (st.lt..st.lt + 5).chain(st.lt + 5..cube).collect(),
        );
        // tape component layout: col low, u high (tape_bits idx = (u<<alloc)|col).
        let pos_tape: Vec<usize> = (st.lt + 5..cube).chain(0..st.lt).collect();
        let pos_ui: Vec<usize> = (0..st.lt).chain(st.lt..st.lt + 5).collect();
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![
                vec![
                    eqt.clone(),
                    ds.clone(),
                    bexp(tape_code, tape_bits, &pos_tape, cube),
                ],
                vec![eqt.clone(), ds, bexp(AUX_LF5, &tt.bits[2], &pos_ui, cube)],
                vec![eqt, dz4, bexp(AUX_LF5, &tt.bits[2], &pos_ui, cube)],
            ],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(
            &spec,
            tape_map_opt(scs.len(), tape_code, st.lt, st.lq, tape_alloc_vars),
            ts,
        );
        scs.push(scf);
        claims.extend(cls);
        crate::c3::tmark("tp:S1");
        crate::c3::rmark("tp:S1");
    }
    // ---- sparse ROUTER support (prover-only driver, [EQM driver 2026-10-22]) ----
    // R(u,j,q) = [j < len(u)]·[q = OFF(u)+j]: the honest nonzero set of
    // the S2n P1 / S3n routed products. LH(u,l)·[j<l] is nonzero only at
    // l = len(u) with j < len(u) (emission rows), and Π_k EQM_k(u,j,q_k)
    // = eq(q, qb(u,j)) is nonzero only at q = qb(u,j) = OFF(u)+j. The
    // stages below bind q FIRST (cube order q, [b,] j, u, l), which
    // makes R PAIR-CLOSED at every round: at q-rounds the needed pairs
    // are exactly the R fibers, and once q is challenge-bound every
    // folded eq/EQM factor is nonzero at both boolean values, so LH and
    // [j<l] are the only zero sources and the R fibers still cover them
    // (superset driver: extra visited entries contribute exact zero; a
    // wrong hint shows up as a verifier-side round mismatch, never a
    // silent value change). Router own-index: q | j<<lq | u<<(lq+3).
    let mut router_idx: Vec<u64> = Vec::with_capacity(st.out_len);
    for u in 0..(1usize << st.lt) {
        let off = tt.f_off[u].0 as u64;
        let len = tt.f_lf[u].0 as u64;
        for j in 0..len {
            let q = off + j;
            debug_assert!(q < (1u64 << st.lq));
            router_idx.push(q | (j << st.lq) | ((u as u64) << (st.lq + 3)));
        }
    }
    debug_assert_eq!(
        router_idx.len(),
        st.out_len,
        "emission rows cover the output exactly once"
    );
    let mk_router = |jb: usize, ub: usize| -> msumcheck::CFactor {
        // jb/ub = first cube position of the j / u lanes in the caller's
        // stage layout (the S3n b lane shifts them).
        msumcheck::CFactor::sparse8(
            router_idx.clone(),
            (0..st.lq).chain(jb..jb + 3).chain(ub..ub + st.lt).collect(),
        )
    };
    // ---- S2n: coverage (bit-sliced) — cube (q: lq, j: 3, u: lt, l: 4):
    //   Σ_q eq(τ_q,q)·( Σ_{u,j,l} LH(u,l)·[j<l]·Π_k EQM_k(u,j,q_k)
    //                   + want(q)·δ_0(u,j,l) ) = 0
    // EQM_k is binary, so on the boolean cube Π_k EQM_k = eq(q, qb(u,j))
    // and the claim is the MLE identity (in q) of
    //   Σ_{u,j} E(u,j)·[qb(u,j) = q] = [q < out_len]  — exactly-once
    // coverage as VALUES against the PUBLIC want table. The δ_0 gate is
    // the eq-at-zero compact form (values-identical to a delta table).
    // [EQM driver] q binds FIRST — see the router block above.
    {
        let cube = st.lt + 7 + st.lq;
        let (jq, ju, jl) = (st.lq, st.lq + 3, st.lq + 3 + st.lt);
        let tq = fresh_point256(st.lq, ts);
        let qpos: Vec<usize> = (0..st.lq).collect();
        let eq_q = fac_eq256(FacKind::Public, tq, qpos.clone());
        // δ_0 over (j, u, l) — one contiguous lane range in this layout
        let dz_ujl = fac_eq256(
            FacKind::Public,
            vec![F256::ZERO; st.lt + 7],
            (jq..cube).collect(),
        );
        let lh_pos: Vec<usize> = (ju..ju + st.lt).chain(jl..cube).collect();
        let lt4 = fac_t(
            FacKind::Public,
            lt4_tab(),
            (jq..jq + 3).chain(jl..cube).collect(),
        );
        let want = fac(
            FacKind::Public,
            msumcheck::CFactor::tab8(
                &(0..(1usize << st.lq))
                    .map(|q| if q < st.out_len { 1u8 } else { 0u8 })
                    .collect::<Vec<u8>>(),
                qpos.clone(),
            ),
        );
        let mut p1: Vec<Factor> = vec![eq_q.clone(), bexp(AUX_LH, &tt.bits[6], &lh_pos, cube), lt4];
        for k in 0..st.lq {
            let pos: Vec<usize> = (ju..ju + st.lt).chain(jq..jq + 3).chain([k]).collect();
            p1.push(bexp(AUX_EQM + k as u32, &tt.bits[10 + k], &pos, cube));
        }
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![p1, vec![eq_q, dz_ujl, want]],
            public_tabs: Vec::new(),
            // [EQM driver] P1: router support; P2: origin point-gate.
            drivers: vec![
                Some(mk_router(jq, ju)),
                Some(msumcheck::CFactor::sparse8(vec![0], (jq..cube).collect())),
            ],
        };
        let (scf, cls) = sc_prove(
            &spec,
            tape_map_opt(scs.len(), tape_code, st.lt, st.lq, tape_alloc_vars),
            ts,
        );
        scs.push(scf);
        claims.extend(cls);
        crate::c3::tmark("tp:S2");
        crate::c3::rmark("tp:S2");
    }
    // ---- S3n: routed byte (bit-sliced) — cube (q: lq, b: 3, j: 3, u: lt, l: 4):
    //   Σ eq(τ_uj)eq(τ_q)eq(τ_b)·LH·[j<l]·Q8(q,b)·Π_k EQM_k(u,j,q_k)
    //   + Σ eq(τ_uj)eq(τ_q)eq(τ_b)·LH·[j<l]·Π_k EQM_k(u,j,q_k)·PB8(u,8j+b) = 0
    // The eq collapse Σ_q eq(τ_q,q)·eq(q,x) = eq(τ_q,x) (boolean x) makes
    // this Σ_{u,j,b} eq·eq·E·eq(τ_q,qb(u,j))·(Q8(qb(u,j),b) + PB8(u,8j+b)):
    // the output byte at the routed index equals the tape byte on the
    // emission support (eq(τ_q,x) ≠ 0 whp) — S3's binding, byte-for-byte.
    // [EQM driver] q binds FIRST, then b; the router (q, j, u lanes; b
    // and l free) is pair-closed at every round.
    {
        let cube = st.lt + 7 + st.lq + 3;
        let (jb, jq, ju, jl) = (st.lq, st.lq + 3, st.lq + 6, st.lq + 6 + st.lt);
        let tuj = fresh_point256(st.lt + 3, ts);
        let tq = fresh_point256(st.lq, ts);
        let tb = fresh_point256(3, ts);
        let eq_uj = fac_eq256(
            FacKind::Public,
            tuj,
            (ju..ju + st.lt).chain(jq..jq + 3).collect(),
        );
        let eq_q = fac_eq256(FacKind::Public, tq, (0..st.lq).collect());
        let eq_b = fac_eq256(FacKind::Public, tb, (jb..jb + 3).collect());
        let lh_pos: Vec<usize> = (ju..ju + st.lt).chain(jl..cube).collect();
        let lt4 = fac_t(
            FacKind::Public,
            lt4_tab(),
            (jq..jq + 3).chain(jl..cube).collect(),
        );
        // Q8 own layout (q, b): q low.
        let q8_pos: Vec<usize> = (0..st.lq).chain(jb..jb + 3).collect();
        // PB8 own layout (u, col=8j+b): col bits 0..2 = b, 3..5 = j (the
        // carried-additions fixture pins the j/b lane order — see the
        // pre-2026-10-18 map note this replaces).
        let pb8_pos: Vec<usize> = (ju..ju + st.lt)
            .chain(jb..jb + 3)
            .chain(jq..jq + 3)
            .collect();
        let mut p1: Vec<Factor> = vec![
            eq_uj.clone(),
            eq_q.clone(),
            eq_b.clone(),
            bexp(AUX_LH, &tt.bits[6], &lh_pos, cube),
            lt4.clone(),
            bexp(AUX_Q8, &tt.bits[5], &q8_pos, cube),
        ];
        for k in 0..st.lq {
            let pos: Vec<usize> = (ju..ju + st.lt).chain(jq..jq + 3).chain([k]).collect();
            p1.push(bexp(AUX_EQM + k as u32, &tt.bits[10 + k], &pos, cube));
        }
        // [SOUNDNESS CORRECTION 2026-10-22, ledger 1e3b89f] P2 carries the
        // SAME q-router (eq(τ_q,q)·Π_k EQM_k) as P1: both q-collapses then
        // share the factor eq(τ_q,qb(u,j)) and the honest sum is
        // Σ eq(τ_uj)eq(τ_b)·E·eq(τ_q,qb)·(Q8(qb,b) + PB8(u,8j+b)) = 0.
        // The first writing gated P2 with δ_0(q) — that P2 collapses
        // WITHOUT the factor and the sum is nonzero (RoundSumMismatch).
        let mut p2: Vec<Factor> = vec![
            eq_uj,
            eq_q,
            eq_b,
            bexp(AUX_LH, &tt.bits[6], &lh_pos, cube),
            lt4,
            bexp(AUX_PB8, &tt.bits[4], &pb8_pos, cube),
        ];
        for k in 0..st.lq {
            let pos: Vec<usize> = (ju..ju + st.lt).chain(jq..jq + 3).chain([k]).collect();
            p2.push(bexp(AUX_EQM + k as u32, &tt.bits[10 + k], &pos, cube));
        }
        let router = mk_router(jq, ju);
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![p1, p2],
            public_tabs: Vec::new(),
            // [EQM driver] both products: router support (b and l swept
            // free, (q,j,u) rides the support).
            drivers: vec![Some(router.clone()), Some(router)],
        };
        let (scf, cls) = sc_prove(
            &spec,
            tape_map_opt(scs.len(), tape_code, st.lt, st.lq, tape_alloc_vars),
            ts,
        );
        scs.push(scf);
        claims.extend(cls);
        crate::c3::tmark("tp:S3");
        crate::c3::rmark("tp:S3");
    }
    // ---- S4b: the router's own pin — over (u, j:3, qt:1, k:5):
    //   Σ eq(t)·( Σ_{k0<lq} δ_{k0}(k)·(EQM_{k0}(u,j,qt) + 1 + qt)
    //            + [k<lq]·(OFF_k(u) + jbit_k(j) + CJ_k(u,j)) ) = 0
    // Pins EQM_k = 1 ⊕ qt ⊕ OFF_k ⊕ j_k ⊕ CJ_k for EVERY k < lq — with
    // S4c (CJ = the carry chain of OFF(u)+j) this makes qb_k the true bit
    // decomposition of OFF(u)+j UNCONDITIONALLY (stronger than the old
    // on-support S4v). k carries the OFF/CJ slice width (5 vars, lq ≤ 32).
    {
        let cube = st.lt + 9;
        let pt = fresh_point256(cube, ts);
        let eqt = fac_eq256(FacKind::Public, pt, (0..cube).collect());
        let kvars: Vec<usize> = (st.lt + 4..cube).collect();
        let klt = fac_t(
            FacKind::Public,
            (0..32usize)
                .map(|k| if k < st.lq { K::ONE } else { K::ZERO })
                .collect(),
            kvars.clone(),
        );
        let off_pos: Vec<usize> = (0..st.lt).chain(kvars.iter().copied()).collect();
        let cj_pos: Vec<usize> = (0..st.lt)
            .chain(st.lt..st.lt + 3)
            .chain(kvars.iter().copied())
            .collect();
        let mut products: Vec<Vec<Factor>> = Vec::new();
        for k0 in 0..st.lq {
            let dk0 = fac_t(
                FacKind::Public,
                (0..32usize)
                    .map(|k| if k == k0 { K::ONE } else { K::ZERO })
                    .collect(),
                kvars.clone(),
            );
            let eqm_pos: Vec<usize> = (0..st.lt)
                .chain(st.lt..st.lt + 3)
                .chain([st.lt + 3])
                .collect();
            products.push(vec![
                eqt.clone(),
                dk0.clone(),
                bexp(AUX_EQM + k0 as u32, &tt.bits[10 + k0], &eqm_pos, cube),
            ]);
            products.push(vec![
                eqt.clone(),
                dk0.clone(),
                fac(FacKind::Public, msumcheck::CFactor::cst(K::ONE)),
            ]);
            products.push(vec![
                eqt.clone(),
                dk0,
                fac(FacKind::Public, msumcheck::CFactor::bits(vec![st.lt + 3])),
            ]);
        }
        products.push(vec![
            eqt.clone(),
            klt.clone(),
            bexp(AUX_OFF, &tt.bits[0], &off_pos, cube),
        ]);
        products.push(vec![
            eqt.clone(),
            klt.clone(),
            fac_t(
                FacKind::Public,
                j_bit_tab(),
                (st.lt..st.lt + 3).chain(kvars.iter().copied()).collect(),
            ),
        ]);
        products.push(vec![eqt, klt, bexp(AUX_CJ, &tt.bits[7], &cj_pos, cube)]);
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products,
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(
            &spec,
            tape_map_opt(scs.len(), tape_code, st.lt, st.lq, tape_alloc_vars),
            ts,
        );
        scs.push(scf);
        claims.extend(cls);
        crate::c3::tmark("tp:S4");
        crate::c3::rmark("tp:S4");
    }
    // ---- S4c: CJ is the carry chain of OFF(u) + j over (u, j:3, i:5, i':5) ----
    // same successor-delta pattern as S1c with the 3-bit j operand public.
    // [bit-sliced EQM routing, 2026-10-22] UNCHANGED binding (the ledger
    // row 7d44231 keeps it); only the CJ bits[] index moved (9 -> 7 with
    // WPJ/CNT gone from the component list).
    {
        let cube = st.lt + 3 + 10;
        let pt = fresh_point256(cube, ts);
        let eqt = fac_eq256(FacKind::Public, pt, (0..cube).collect());
        let ipos = st.lt + 3;
        let dsucc = fac_t(
            FacKind::Public,
            succ_delta_tab(),
            (ipos..ipos + 5).chain(ipos + 5..ipos + 10).collect(),
        );
        let d00 = fac_t(
            FacKind::Public,
            corner_delta_tab(0, 0),
            (ipos..ipos + 5).chain(ipos + 5..ipos + 10).collect(),
        );
        let d31 = fac_t(
            FacKind::Public,
            corner_delta_tab(31, 31),
            (ipos..ipos + 5).chain(ipos + 5..ipos + 10).collect(),
        );
        let jbit = fac_t(
            FacKind::Public,
            j_bit_tab(),
            (st.lt..st.lt + 3).chain(ipos..ipos + 5).collect(),
        );
        let pos_off: Vec<usize> = (0..st.lt).chain(ipos..ipos + 5).collect();
        let pos_cj: Vec<usize> = (0..st.lt)
            .chain(st.lt..st.lt + 3)
            .chain(ipos..ipos + 5)
            .collect();
        let pos_cj2: Vec<usize> = (0..st.lt)
            .chain(st.lt..st.lt + 3)
            .chain(ipos + 5..ipos + 10)
            .collect();
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![
                vec![
                    eqt.clone(),
                    dsucc.clone(),
                    bexp(AUX_CJ, &tt.bits[7], &pos_cj2, cube),
                ],
                vec![eqt.clone(), d00, bexp(AUX_CJ, &tt.bits[7], &pos_cj, cube)],
                vec![
                    eqt.clone(),
                    dsucc.clone(),
                    bexp(AUX_OFF, &tt.bits[0], &pos_off, cube),
                    jbit.clone(),
                ],
                vec![
                    eqt.clone(),
                    dsucc.clone(),
                    bexp(AUX_OFF, &tt.bits[0], &pos_off, cube),
                    bexp(AUX_CJ, &tt.bits[7], &pos_cj, cube),
                ],
                vec![
                    eqt.clone(),
                    dsucc,
                    jbit.clone(),
                    bexp(AUX_CJ, &tt.bits[7], &pos_cj, cube),
                ],
                vec![
                    eqt,
                    d31,
                    bexp(AUX_OFF, &tt.bits[0], &pos_off, cube),
                    bexp(AUX_CJ, &tt.bits[7], &pos_cj, cube),
                ],
            ],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(
            &spec,
            tape_map_opt(scs.len(), tape_code, st.lt, st.lq, tape_alloc_vars),
            ts,
        );
        scs.push(scf);
        claims.extend(cls);
        crate::c3::tmark("tp:S4");
        crate::c3::rmark("tp:S4");
    }
    let _ = tape_alloc_vars;
    // ---- S6': LH boolean, one-hot, tied to LF5 over (u, l:4, i:5); eq over u ----
    // p1-p5 gated by d0(i) (an un-gated product replicated over i sums to
    // 32 copies = 0 in char 2); p6 = [eu, delta(l=0), pow2(i), LF5(u,i)]
    // ties valLH(u) = sum_l l*LH to the COMMITTED LF5 value — the old p6
    // used a free Derived f_lf final (aggregate-only).
    {
        let cube = st.lt + 9;
        let pu = fresh_point256(st.lt, ts);
        let eqt = fac_eq256(FacKind::Public, pu, (0..st.lt).collect());
        // delta over the l bits ONLY — the cube is (u, l:4, i:5); a
        // (idx >> lt) == 0 test would also zero the i dimension and turn
        // p6 into a single-bit read.
        let dl = fac_t(
            FacKind::Public,
            {
                let mut v = vec![K::ZERO; 16];
                v[0] = K::ONE;
                v
            },
            (st.lt..st.lt + 4).collect(),
        );
        let lv = fac(
            FacKind::Public,
            msumcheck::CFactor::bits((st.lt..st.lt + 4).collect()),
        );
        let d0i = fac_t(FacKind::Public, i0_delta_tab(), (st.lt + 4..cube).collect());
        let pow2 = fac_t(FacKind::Public, pow2_i_tab(), (st.lt + 4..cube).collect());
        let pos_lh: Vec<usize> = pref(st.lt + 4);
        let pos_lf5: Vec<usize> = (0..st.lt).chain(st.lt + 4..cube).collect();
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![
                vec![
                    eqt.clone(),
                    d0i.clone(),
                    bexp(AUX_LH, &tt.bits[6], &pos_lh, cube),
                    bexp(AUX_LH, &tt.bits[6], &pos_lh, cube),
                ],
                vec![
                    eqt.clone(),
                    d0i.clone(),
                    bexp(AUX_LH, &tt.bits[6], &pos_lh, cube),
                ],
                vec![
                    eqt.clone(),
                    d0i.clone(),
                    bexp(AUX_LH, &tt.bits[6], &pos_lh, cube),
                ],
                vec![
                    eqt.clone(),
                    dl.clone(),
                    d0i.clone(),
                    fac(FacKind::Public, msumcheck::CFactor::cst(K::ONE)),
                ],
                vec![
                    eqt.clone(),
                    d0i.clone(),
                    bexp(AUX_LH, &tt.bits[6], &pos_lh, cube),
                    lv.clone(),
                ],
                vec![eqt, dl, pow2, bexp(AUX_LF5, &tt.bits[2], &pos_lf5, cube)],
            ],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(
            &spec,
            tape_map_opt(scs.len(), tape_code, st.lt, st.lq, tape_alloc_vars),
            ts,
        );
        scs.push(scf);
        claims.extend(cls);
        crate::c3::tmark("tp:S6");
        crate::c3::rmark("tp:S6");
    }

    // ---- S7: 64-bit wrapper ties over (u, i:6) — valOFFW = valOFF and
    // valOFFSW = valOFFS (the wrappers feed the tape-scan twist stage's
    // 64-bit priors; the 32-bit tables stay the tape stage's own). The
    // 32-bit factors sit on the cube's LOW 5 i-vars and are gated by
    // d(i6 = 0) so they fire once (an un-gated replica sums to 0); d32
    // pins the wrappers' bit 32 to zero.
    {
        let cube = st.lt + 6;
        let pu = fresh_point256(st.lt, ts);
        let eqt = fac_eq256(FacKind::Public, pu, (0..st.lt).collect());
        let pow6 = fac_t(FacKind::Public, pow2_64_tab(), (st.lt..cube).collect());
        let d6 = fac_t(FacKind::Public, i6_zero_tab(), (st.lt + 5..cube).collect());
        let d32 = fac_t(FacKind::Public, i6_32_tab(), (st.lt..cube).collect());
        let pos_w: Vec<usize> = pref(cube);
        let pos_32: Vec<usize> = (0..st.lt).chain(st.lt..st.lt + 5).collect();
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![
                vec![
                    eqt.clone(),
                    pow6.clone(),
                    bexp(AUX_OFFW, &tt.bits[8], &pos_w, cube),
                ],
                vec![
                    eqt.clone(),
                    pow6.clone(),
                    d6.clone(),
                    bexp(AUX_OFF, &tt.bits[0], &pos_32, cube),
                ],
                vec![
                    eqt.clone(),
                    d32.clone(),
                    bexp(AUX_OFFW, &tt.bits[8], &pos_w, cube),
                ],
                vec![
                    eqt.clone(),
                    pow6.clone(),
                    bexp(AUX_OFFSW, &tt.bits[9], &pos_w, cube),
                ],
                vec![
                    eqt.clone(),
                    pow6,
                    d6,
                    bexp(AUX_OFFS, &tt.bits[1], &pos_32, cube),
                ],
                vec![eqt, d32, bexp(AUX_OFFSW, &tt.bits[9], &pos_w, cube)],
            ],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(
            &spec,
            tape_map_opt(scs.len(), tape_code, st.lt, st.lq, tape_alloc_vars),
            ts,
        );
        scs.push(scf);
        claims.extend(cls);
        crate::c3::tmark("tp:S7");
        crate::c3::rmark("tp:S7");
    }
    // ---- D1: Q8 = public output at a random point ----
    {
        let pt = fresh_point256(st.lq + 3, ts);
        let v = mle_eval_bits256(&tt.bits[5], &pt);
        assert_eq!(
            v,
            q8_public_mle256(&tt.output, tt.log_l2, &pt),
            "D1: Q8 table must equal the public output"
        );
        claims.push((AUX_Q8, pt, v));
    }
    // ---- D2: OFF row 0 = 0 (u-vars boolean-zero, i-vars random) ----
    {
        let r5 = fresh_point256(5, ts);
        let mut pt = vec![F256::ZERO; st.lt];
        pt.extend_from_slice(&r5);
        claims.push((AUX_OFF, pt, F256::ZERO));
    }
    // ---- D3: OFFS last row = encoding of |output| ----
    {
        let r5 = fresh_point256(5, ts);
        let mut v = F256::ZERO;
        for i in 0..32usize {
            v = v + mpoly::eq_eval256(&r5, i as u64) * F256::from_k(K((tt.out_len as u128 >> i) & 1));
        }
        let mut pt = vec![F256::ONE; st.lt];
        pt.extend_from_slice(&r5);
        claims.push((AUX_OFFS, pt, v));
    }
    // ---- D4: PB8 == W tape bytes (paired claims) ----
    {
        // PB8 cube (u, col6): u low. Tape component cube (col_alloc, u): col low.
        let p = fresh_point256(st.lt + 6, ts); // [u vars, col vars c0..c5]
                                            // [DIET#7] streaming bit evals — the as_k+mle_eval path held ~4 GiB
                                            // of transient per eval at 2^21 (the OOM crossing). EQM renumbering:
                                            // PB8 is tt.bits[4] post-redesign (bits[5] is D1's Q8).
        let v = mle_eval_bits256(&tt.bits[4], &p);
        let mut pt_tape = Vec::with_capacity(st.lt + tape_alloc_vars);
        pt_tape.extend_from_slice(&p[st.lt..]); // col vars c0..c5 (low)
        for _ in 6..tape_alloc_vars {
            pt_tape.push(F256::ZERO); // higher col bits
        }
        pt_tape.extend_from_slice(&p[..st.lt]); // u vars (high)
        let v2 = mle_eval_bits256(tape_bits, &pt_tape);
        assert_eq!(v, v2, "D4: PB8 copy must equal the tape segment bytes");
        claims.push((AUX_PB8, p, v));
        claims.push((tape_code, pt_tape, v));
        d4_value = v;
    }
    Ok((TapeStageProof { scs, d4: d4_value }, claims))
