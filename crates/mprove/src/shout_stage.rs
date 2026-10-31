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

/// The shout stage proof: H1..H6 sumchecks + the ROM-opening claims are
/// collected as stage claims; the ROMC claims return separately for the
/// dedicated cm_ROM opening.
pub struct ShoutStageProof {
    pub scs: Vec<ScProof>,
}

impl Clone for ShoutStageProof {
    fn clone(&self) -> Self {
        ShoutStageProof {
            scs: self.scs.clone(),
        }
    }
}

pub struct ShoutStage {
    pub lt: usize,
    pub la: usize, // a_rom vars
    pub lw: usize, // width bit-vars (pow2-padded)
}

impl ShoutStage {
    pub fn new(log_t: u32, a_rom: u32, width_bits: u32) -> ShoutStage {
        ShoutStage {
            lt: log_t as usize,
            la: a_rom as usize,
            lw: (width_bits as usize).next_power_of_two().trailing_zeros() as usize,
        }
    }
    fn c_um(&self) -> usize {
        self.lt + self.la
    }
    fn c_ui(&self) -> usize {
        self.lt + self.la
    }
    fn c_ub(&self) -> usize {
        self.lt + self.lw
    }
    fn c_mb(&self) -> usize {
        self.la + self.lw
    }
}

/// Prover: `fetch_bits`/`pc_bits` from [`shout_witness_bits`], `ohf_sup`
/// = the sparse one-hot support from [`build_ohf_support`] ([w3-ohf]: the
/// dense t×2^a_rom table is never materialized — a single dense row stays
/// derivable on demand from pc_bits, and the committed mosaic block is
/// scattered from this same support), `rom_bits` = [`rom_bit_table`].
/// Returns (wire proof, mosaic claims, ROM-opening claims on rom_bits).
pub fn prove_shout(
    st: &ShoutStage,
    fetch_bits: &[u8],
    pc_bits: &[u8],
    ohf_sup: &[u64],
    rom_bits: &[u8],
    fetch_code: u32, // SegId::Fetch mosaic component code
    fetch_alloc_vars: usize,
    pc_code: u32, // SegId::Pc
    pc_alloc_vars: usize,
    ts: &mut Transcript,
) -> Result<
    (
        ShoutStageProof,
        Vec<(u32, Vec<F256>, F256)>,
        Vec<(Vec<F256>, F256)>,
    ),
    String,
> {
    let lt = st.lt;
    let la = st.la;
    let lw = st.lw;
    let mut scs = Vec::new();
    let mut claims: Vec<(u32, Vec<F256>, F256)> = Vec::new();
    let mut rom_claims: Vec<(Vec<F256>, F256)> = Vec::new();
    let t = 1usize << lt;

    // derived tables
    let gam: Vec<K> = (0..(1usize << lw))
        .map(|_| ts.challenge_field(dom::SHOUT))
        .collect();
    let pf: Vec<K> = (0..t)
        .map(|u| {
            let mut v = K::ZERO;
            for i in 0..la {
                v = v + K(1u128 << i) * K(pc_bits[u + (i << lt)] as u128);
            }
            v
        })
        .collect();
    let fy: Vec<K> = (0..t)
        .map(|u| {
            let mut v = K::ZERO;
            for b in 0..(1usize << lw) {
                let bit = fetch_bits.get(u + (b << lt)).copied().unwrap_or(0) & 1;
                v = v + gam[b] * K(bit as u128);
            }
            v
        })
        .collect();
    let ry: Vec<K> = (0..(1usize << la))
        .map(|m| {
            let mut v = K::ZERO;
            for b in 0..(1usize << lw) {
                let bit = rom_bits.get(m + (b << st.la)).copied().unwrap_or(0) & 1;
                v = v + gam[b] * K(bit as u128);
            }
            v
        })
        .collect();

    // OHF as a shared SPARSE source ([w3-ohf]): the t nonzero support
    // entries, one Arc copy shared by H1/H2/H4 — the dense t×2^{a_rom}
    // byte table is never built (the sha-scale trace breaker). The
    // engine folds it as EF::Sparse (support-first); values identical to
    // the materialized table's, pinned by sparse8_matches_tab8_onehot.
    let ohf8 = msumcheck::CFactor::sparse8s(
        std::sync::Arc::new(ohf_sup.iter().map(|&i| (i, F256::ONE)).collect()),
        pref(st.c_um()),
    );

    // H1 (u, m): OHF boolean + one-hot; eq over u.
    {
        crate::c3::rmark("shout:H1");
        let cube = st.c_um();
        let pu = fresh_point_shout(lt, ts);
        let eq_u = fac_eq(FacKind::Public, pu, (0..lt).collect());
        let dm = fac_t(
            FacKind::Public,
            delta_zero_tab(cube - lt),
            (lt..cube).collect(),
        );
        let ohf_k = fac(FacKind::Base(AUX_OHF, pref(cube)), ohf8.clone());
        let ones_cf = fac(FacKind::Public, msumcheck::CFactor::cst(K::ONE));
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::SHOUT,
            products: vec![
                vec![eq_u.clone(), ohf_k.clone(), ohf_k.clone()],
                vec![eq_u.clone(), ohf_k.clone()],
                vec![eq_u.clone(), ohf_k.clone()],
                vec![eq_u.clone(), dm, ones_cf],
            ],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(&spec, None, ts);
        scs.push(scf);
        claims.extend(cls);
    }
    // H2 (u, m): value tie OHF*MF = PF; eq over u.
    {
        crate::c3::rmark("shout:H2");
        let cube = st.c_um();
        let pu = fresh_point_shout(lt, ts);
        let eq_u = fac_eq(FacKind::Public, pu, (0..lt).collect());
        let dm = fac_t(
            FacKind::Public,
            delta_zero_tab(cube - lt),
            (lt..cube).collect(),
        );
        let mf = fac(
            FacKind::Public,
            msumcheck::CFactor::bits((lt..cube).collect()),
        );
        let ohf_k = fac(FacKind::Base(AUX_OHF, pref(cube)), ohf8.clone());
        let pf_rep = fac_t(
            FacKind::Derived((0..lt).collect()),
            pf.clone(),
            (0..lt).collect(),
        );
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::SHOUT,
            products: vec![vec![eq_u.clone(), ohf_k, mf], vec![eq_u, dm, pf_rep]],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(&spec, None, ts);
        scs.push(scf);
        claims.extend(cls);
    }
    // H3 (u, i): PF encoding from the Pc segment bits (i = bit-index vars).
    {
        crate::c3::rmark("shout:H3");
        let cube = lt + pc_alloc_vars;
        let pu = fresh_point_shout(lt, ts);
        #[cfg(test)]
        eprintln!(
            "H3 prover pu {:?}",
            pu.iter().map(|k| k.0 % 97).collect::<Vec<_>>()
        );
        let eq_u = fac_eq(FacKind::Public, pu, (0..lt).collect());
        let di = fac_t(
            FacKind::Public,
            delta_zero_tab(cube - lt),
            (lt..cube).collect(),
        );
        // pow2 over the pc-index bits: same values as pow2_u_i, kept as the
        // small (2^pc_alloc_vars)-entry source table at its own positions.
        let per = 1usize << pc_alloc_vars;
        let pow2 = fac_t(
            FacKind::Public,
            (0..per).map(|i| K(1u128 << i.min(per - 1))).collect(),
            (lt..cube).collect(),
        );
        // pcbits: value = pc bit (u, i) — identity gather over the cube.
        let pcbits = fac(
            FacKind::Base(pc_code, seg_positions(lt, pc_alloc_vars)),
            shout_tab8(pc_bits, cube),
        );
        let pf_rep = fac_t(
            FacKind::Derived((0..lt).collect()),
            pf.clone(),
            (0..lt).collect(),
        );
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::SHOUT,
            products: vec![vec![eq_u.clone(), di, pf_rep], vec![eq_u, pcbits, pow2]],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(&spec, None, ts);
        scs.push(scf);
        claims.extend(cls);
    }
    // H4 (u, m): OHF*(Fy + Ry) = 0 pointwise; eq over the full cube.
    {
        crate::c3::rmark("shout:H4");
        let cube = st.c_um();
        let pt = fresh_point_shout(cube, ts);
        let eqt = fac_eq(FacKind::Public, pt, pref(cube));
        let ohf_k = fac(FacKind::Base(AUX_OHF, pref(cube)), ohf8.clone());
        let fy_rep = fac_t(
            FacKind::Derived((0..lt).collect()),
            fy.clone(),
            (0..lt).collect(),
        );
        let ry_rep = fac_t(
            FacKind::Derived((lt..lt + la).collect()),
            ry.clone(),
            (lt..lt + la).collect(),
        );
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::SHOUT,
            products: vec![
                vec![eqt.clone(), ohf_k.clone(), fy_rep],
                vec![eqt, ohf_k, ry_rep],
            ],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(&spec, None, ts);
        scs.push(scf);
        claims.extend(cls);
    }
    // H5 (u, b): Fy encoding from the Fetch segment bits (gamma batch).
    {
        crate::c3::rmark("shout:H5");
        let cube = st.c_ub();
        let pu = fresh_point_shout(lt, ts);
        let eq_u = fac_eq(FacKind::Public, pu, (0..lt).collect());
        let db = fac_t(
            FacKind::Public,
            delta_zero_tab(cube - lt),
            (lt..cube).collect(),
        );
        let gb = fac_t(FacKind::Public, gam.clone(), (lt..cube).collect());
        let fbits = fac(
            FacKind::Base(fetch_code, seg_positions(lt, fetch_alloc_vars)),
            shout_tab8(fetch_bits, cube),
        );
        let fy_rep = fac_t(
            FacKind::Derived((0..lt).collect()),
            fy.clone(),
            (0..lt).collect(),
        );
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::SHOUT,
            products: vec![vec![eq_u.clone(), db, fy_rep], vec![eq_u, fbits, gb]],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(&spec, None, ts);
        scs.push(scf);
        claims.extend(cls);
    }
    // H6 (m, b): Ry encoding from the ROM bits (claims -> cm_ROM opening).
    {
        crate::c3::rmark("shout:H6");
        let cube = st.c_mb();
        let pm = fresh_point_shout(la, ts);
        let eq_m = fac_eq(FacKind::Public, pm, (0..la).collect());
        let db = fac_t(
            FacKind::Public,
            delta_zero_tab(cube - la),
            (la..cube).collect(),
        );
        let gb = fac_t(FacKind::Public, gam.clone(), (la..cube).collect());
        let rb = fac(FacKind::Rom, shout_tab8(rom_bits, cube));
        let ry_rep = fac_t(
            FacKind::Derived((0..la).collect()),
            ry.clone(),
            (0..la).collect(),
        );
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::SHOUT,
            products: vec![vec![eq_m.clone(), db, ry_rep], vec![eq_m, rb, gb]],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove_rom(&spec, &mut rom_claims, ts);
        scs.push(scf);
    }
    #[cfg(test)]
    {
        for (code, pt, v) in &claims {
            // Segment claims carry [col, u] points; the local tables are
            // u-low — reorder before evaluating.
            let (tab, alloc): (Vec<K>, usize) = if *code == AUX_OHF {
                // [w3-ohf] dense-on-demand FROM THE SUPPORT (test scale
                // only): same values the sparse source folds.
                let mut tab = vec![K::ZERO; 1usize << (lt + la)];
                for &i in ohf_sup {
                    tab[i as usize] = K::ONE;
                }
                (tab, 0)
            } else if *code == pc_code {
                (
                    pc_bits.iter().map(|&b| K(b as u128)).collect(),
                    pc_bits.len() / (1usize << (pt.len() - pc_alloc_vars)),
                )
            } else if *code == fetch_code {
                (
                    fetch_bits.iter().map(|&b| K(b as u128)).collect(),
                    fetch_bits.len() / (1usize << (pt.len() - fetch_alloc_vars)),
                )
            } else {
                continue;
            };
            let eval_pt: Vec<F256> = if alloc == 0 {
                pt.clone()
            } else {
                let a = alloc.trailing_zeros() as usize;
                let mut q = pt[a..].to_vec();
                q.extend_from_slice(&pt[..a]);
                q
            };
            let got = mle_eval256(&tab, &eval_pt);
            assert_eq!(got, *v, "shout self-check: false claim code {code}");
        }
    }
    Ok((ShoutStageProof { scs }, claims, rom_claims))
}

fn fresh_point_shout(n: usize, ts: &mut Transcript) -> Vec<K> {
    (0..n).map(|_| ts.challenge_field(dom::SHOUT)).collect()
}

/// 1 iff all `n` own bits are zero (the shout dm/di/db delta tables).
/// Kept as the SMALL table at its own cube positions — a one-entry sparse
/// support, so products carrying it enumerate support x free vars instead
/// of scanning the cube (values identical to the materialized delta).
fn delta_zero_tab(n: usize) -> Vec<K> {
    let mut v = vec![K::ZERO; 1usize << n];
    v[0] = K::ONE;
    v
}

/// Identity byte-table factor over `cube` vars for the shout bit tables
/// (ohf/pc/fetch/rom: source index == cube index). Shares the source when
/// its length is exactly 2^cube (every shout geometry today); the
/// materialized fallback is defensive and value-identical.
fn shout_tab8(src: &[u8], cube: usize) -> msumcheck::CFactor {
    if src.len() == 1usize << cube {
        msumcheck::CFactor::tab8(src, pref(cube))
    } else {
        msumcheck::CFactor::tab(
            (0..(1usize << cube)).map(|i| K(src[i] as u128)).collect(),
            pref(cube),
        )
    }
}

/// sc_prove variant whose FacKind::Rom factor claims go to `out` as
/// (point, value) pairs for the dedicated cm_ROM opening.
fn sc_prove_rom(
    spec: &ScSpec,
    out: &mut Vec<(Vec<F256>, F256)>,
    ts: &mut Transcript,
) -> (ScProof, Vec<(u32, Vec<F256>, F256)>) {
    let (proof, cls) = sc_prove(spec, None, ts);
    for (code, pt, v) in cls {
        if code == 999 {
            out.push((pt, v));
        }
    }
    (proof, Vec::new())
}

/// FacKind::Rom claims: position-aware points over the (m, b) cube.
/// Segment-component claim positions: col vars first (low), then u vars —
/// the mosaic segment layout is (col low, u high).
pub fn seg_positions_public(lt: usize, alloc_vars: usize) -> Vec<usize> {
    seg_positions(lt, alloc_vars)
}

fn seg_positions(lt: usize, alloc_vars: usize) -> Vec<usize> {
    let col: Vec<usize> = (lt..lt + alloc_vars).collect();
    let u: Vec<usize> = (0..lt).collect();
    [col, u].concat()
}

fn fetch_positions(lt: usize, alloc: usize, lw: usize) -> Vec<usize> {
    (0..lt).chain(lt..lt + lw.min(alloc)).collect()
}

/// Jailed verifier: rebuilds public factors only; checks the six sumchecks
/// and returns (mosaic claims, ROM-opening claims).
pub fn verify_shout(
    st: &ShoutStage,
    pc_alloc_vars: usize,
    fetch_alloc_vars: usize,
    pc_code: u32,
    fetch_code: u32,
    rom_log_len: usize, // rom_bit_table trailing zeros (>= 13)
    proof: &ShoutStageProof,
    ts: &mut Transcript,
) -> Result<(Vec<(u32, Vec<F256>, F256)>, Vec<(Vec<F256>, F256)>), String> {
    let lt = st.lt;
    let la = st.la;
    let lw = st.lw;
    if proof.scs.len() != 6 {
        return Err(format!("shout: {} sumchecks, want 6", proof.scs.len()));
    }
    let _ = rom_log_len;
    // The gamma vector is drawn FIRST (H5/H6 depend on it).
    let gam: Vec<K> = (0..(1usize << lw))
        .map(|_| ts.challenge_field(dom::SHOUT))
        .collect();
    let mut claims: Vec<(u32, Vec<F256>, F256)> = Vec::new();
    let mut rom_claims: Vec<(Vec<F256>, F256)> = Vec::new();
    // (num_vars, kinds, tabs) per sumcheck, built with the same draws the
    // prover made.
    for i in 0..6 {
        let (num_vars, kinds, tabs): (usize, Vec<Vec<FacKind>>, Vec<PubTab>) = match i {
            0 | 1 => {
                let cube = lt + la;
                let pu = fresh_point_shout(lt, ts);
                let eq_u = PubTab::EqAt {
                    point: pu,
                    positions: (0..lt).collect(),
                };
                let dm = PubTab::DeltaZero { from: lt, to: cube };
                let e = eq_u.clone();
                let tabs = if i == 0 {
                    vec![
                        e.clone(),
                        e.clone(),
                        e.clone(),
                        e.clone(),
                        dm.clone(),
                        PubTab::Ones,
                    ]
                } else {
                    let mf = PubTab::BitsLinear { from: lt, to: cube };
                    vec![e.clone(), mf, e, dm]
                };
                let kinds = if i == 0 {
                    vec![
                        vec![
                            FacKind::Public,
                            FacKind::Base(AUX_OHF, pref(cube)),
                            FacKind::Base(AUX_OHF, pref(cube)),
                        ],
                        vec![FacKind::Public, FacKind::Base(AUX_OHF, pref(cube))],
                        vec![FacKind::Public, FacKind::Base(AUX_OHF, pref(cube))],
                        vec![FacKind::Public, FacKind::Public, FacKind::Public],
                    ]
                } else {
                    vec![
                        vec![
                            FacKind::Public,
                            FacKind::Base(AUX_OHF, pref(cube)),
                            FacKind::Public,
                        ],
                        vec![
                            FacKind::Public,
                            FacKind::Public,
                            FacKind::Derived((0..lt).collect()),
                        ],
                    ]
                };
                (cube, kinds, tabs)
            }
            2 => {
                let cube = lt + pc_alloc_vars;
                let pu = fresh_point_shout(lt, ts);
                #[cfg(test)]
                eprintln!(
                    "H3 verifier pu {:?}",
                    pu.iter().map(|k| k.0 % 97).collect::<Vec<_>>()
                );
                let eq_u = PubTab::EqAt {
                    point: pu,
                    positions: (0..lt).collect(),
                };
                let di = PubTab::DeltaZero { from: lt, to: cube };
                // pow2 over the pc-index bits: same builder, small cube (the
                // eval-side assert guards pc_alloc_vars <= PUBTAB_SMALL_MAX).
                let pow2_small = pow2_u_i(pc_alloc_vars, 0, 1usize << pc_alloc_vars);
                (
                    cube,
                    vec![
                        vec![
                            FacKind::Public,
                            FacKind::Public,
                            FacKind::Derived((0..lt).collect()),
                        ],
                        vec![
                            FacKind::Public,
                            FacKind::Base(pc_code, seg_positions(lt, pc_alloc_vars)),
                            FacKind::Public,
                        ],
                    ],
                    vec![
                        eq_u.clone(),
                        di,
                        eq_u,
                        PubTab::Small {
                            vars: (lt..cube).collect(),
                            table: pow2_small,
                        },
                    ],
                )
            }
            3 => {
                let cube = lt + la;
                let pt = fresh_point_shout(cube, ts);
                let eqt = PubTab::EqAt {
                    point: pt,
                    positions: (0..cube).collect(),
                };
                (
                    cube,
                    vec![
                        vec![
                            FacKind::Public,
                            FacKind::Base(AUX_OHF, pref(cube)),
                            FacKind::Derived((0..lt).collect()),
                        ],
                        vec![
                            FacKind::Public,
                            FacKind::Base(AUX_OHF, pref(cube)),
                            FacKind::Derived((lt..lt + la).collect()),
                        ],
                    ],
                    vec![eqt.clone(), eqt],
                )
            }
            4 => {
                let cube = lt + lw;
                let pu = fresh_point_shout(lt, ts);
                let eq_u = PubTab::EqAt {
                    point: pu,
                    positions: (0..lt).collect(),
                };
                let db = PubTab::DeltaZero { from: lt, to: cube };
                let gb = PubTab::Small {
                    vars: (lt..cube).collect(),
                    table: gam.clone(),
                };
                (
                    cube,
                    vec![
                        vec![
                            FacKind::Public,
                            FacKind::Public,
                            FacKind::Derived((0..lt).collect()),
                        ],
                        vec![
                            FacKind::Public,
                            FacKind::Base(fetch_code, seg_positions(lt, fetch_alloc_vars)),
                            FacKind::Public,
                        ],
                    ],
                    vec![eq_u.clone(), db, eq_u, gb],
                )
            }
            _ => {
                let cube = la + lw;
                let pm = fresh_point_shout(la, ts);
                let eq_m = PubTab::EqAt {
                    point: pm,
                    positions: (0..la).collect(),
                };
                let db = PubTab::DeltaZero { from: la, to: cube };
                let gb = PubTab::Small {
                    vars: (la..cube).collect(),
                    table: gam.clone(),
                };
                (
                    cube,
                    vec![
                        vec![
                            FacKind::Public,
                            FacKind::Public,
                            FacKind::Derived((0..la).collect()),
                        ],
                        vec![FacKind::Public, FacKind::Rom, FacKind::Public],
                    ],
                    vec![eq_m.clone(), db, eq_m, gb],
                )
            }
        };
        let (_, cls) = sc_verify(
            &kinds,
            num_vars,
            num_vars,
            F256::ZERO,
            dom::SHOUT,
            &tabs,
            &proof.scs[i],
            ts,
            None,
        )
        .map_err(|e| format!("shout sc{i}: {e}"))?;
        for (code, pt, v) in cls {
            if code == 999 {
                rom_claims.push((pt, v));
            } else {
                claims.push((code, pt, v));
            }
        }
    }
    Ok((claims, rom_claims))
}

#[cfg(test)]
mod shout_tests {
    use super::*;

    fn setup() -> (
        mspartan::WitnessBits,
        mvm::rom::Rom,
        u32,
        usize,
        usize,
        usize,
        usize,
    ) {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../guests/committed/fibonacci.elf"),
        )
        .unwrap();
        let prog = mvm::elf::load(&bytes).unwrap();
        let input = [3u8; 32];
        let sys = crate::protocol3::build_vs(&prog, &input, 1 << 13).unwrap();
        let w_bits = sys.w_rows.clone();
        let exp = mvm::virt::expand(&prog).unwrap();
        let rom = mvm::rom::Rom::build(&exp);
        let layout = marith::layout::Layout::new(exp.a_rom, 30, sys.log_t);
        let pc_base = layout.col_base(marith::layout::SegId::Pc) as usize;
        let fetch_base = layout.col_base(marith::layout::SegId::Fetch) as usize;
        let pc_alloc = layout
            .segs
            .iter()
            .find(|s| s.id == marith::layout::SegId::Pc)
            .unwrap()
            .alloc
            .trailing_zeros() as usize;
        let fetch_alloc = layout
            .segs
            .iter()
            .find(|s| s.id == marith::layout::SegId::Fetch)
            .unwrap()
            .alloc
            .trailing_zeros() as usize;
        (
            w_bits,
            rom,
            sys.log_t,
            pc_base,
            fetch_base,
            pc_alloc,
            fetch_alloc,
        )
    }

    #[test]
    fn shout_stage_roundtrip_and_tamper() {
        let (w_bits, rom, log_t, pc_base, fetch_base, pc_alloc, fetch_alloc) = setup();
        let a_rom = rom.a_rom;
        let width = mvm::rom::RomRow::width_bits(a_rom) as u32;
        let st = ShoutStage::new(log_t, a_rom, width);
        let (fetch_bits, pc_bits) = shout_witness_bits(&w_bits, a_rom, log_t, pc_base, fetch_base);
        // [w3-ohf] sparse source; the dense form is kept only as the
        // cross-check that the support IS the one-hot table.
        let ohf_sup = build_ohf_support(&pc_bits, a_rom, log_t);
        {
            let dense = build_ohf(&pc_bits, a_rom, log_t);
            for (i, &b) in dense.iter().enumerate() {
                let in_sup = ohf_sup.binary_search(&(i as u64)).is_ok();
                assert_eq!(b & 1, in_sup as u8, "support != dense at {i}");
            }
            assert_eq!(ohf_sup.len(), 1usize << log_t as usize, "one entry per u");
        }
        let rom_bits = rom_bit_table(&rom);
        let fetch_code = marith::layout::SegId::Fetch.code();
        let pc_code = marith::layout::SegId::Pc.code();
        // brute witness check: fetch row == ROM row at pc(u)
        {
            let t = 1usize << log_t as usize;
            let w = mvm::rom::RomRow::width_bits(a_rom) as usize;
            for u in 0..t {
                let mut m = 0usize;
                for i in 0..a_rom as usize {
                    m |= (pc_bits[u + (i << log_t as usize)] as usize) << i;
                }
                for b in 0..w {
                    let fb = fetch_bits[u + (b << log_t as usize)];
                    let rb = rom_bits[m + ((b as usize) << a_rom as usize)];
                    if fb != rb {
                        panic!(
                            "fetch != ROM at u={u} b={b} (m={m}): fb={} rb={} rom_row_bit={}",
                            fb,
                            rb,
                            rom.rows[m].to_bits(a_rom)[b]
                        );
                    }
                }
            }
        }
        {
            let row0: Vec<u8> = rom.rows[0].to_bits(a_rom).into_iter().take(8).collect();
            let a = a_rom as usize;
            let cols: Vec<u8> = (0..8)
                .map(|b| rom_bits[0 + (b << a.trailing_zeros())])
                .collect();
            let rows: Vec<u8> = (0..8).map(|m| rom_bits[m]).collect();
            eprintln!(
                "row0={:?} col-read={:?} row-read={:?} a={}",
                row0, cols, rows, a
            );
        }
        let mut ts = Transcript::new("magnetar-m3-shout");
        let t0 = std::time::Instant::now();
        let (proof, claims_p, rom_claims_p) = prove_shout(
            &st,
            &fetch_bits,
            &pc_bits,
            &ohf_sup,
            &rom_bits,
            fetch_code,
            fetch_alloc,
            pc_code,
            pc_alloc,
            &mut ts,
        )
        .expect("prove_shout");
        let t_prove = t0.elapsed();
        assert!(!rom_claims_p.is_empty());
        let mut tv = Transcript::new("magnetar-m3-shout");
        let (claims_v, rom_claims_v) = verify_shout(
            &st,
            pc_alloc,
            fetch_alloc,
            pc_code,
            fetch_code,
            rom_bits.len().trailing_zeros() as usize,
            &proof,
            &mut tv,
        )
        .expect("verify_shout");
        let norm = |c: Vec<(u32, Vec<F256>, F256)>| {
            let mut v = c;
            v.sort_by(|a, b| (a.0, format!("{:?}", a.1)).cmp(&(b.0, format!("{:?}", b.1))));
            v
        };
        assert_eq!(
            norm(claims_p.clone()),
            norm(claims_v),
            "mosaic claims agree"
        );
        assert_eq!(rom_claims_p, rom_claims_v, "rom claims agree");
        // ROM claims verify against the committed ROM bit table.
        let mut to = Transcript::new("magnetar-m3-romopen");
        let (op, cm) = crate::pcs::open_bit_table_claims(
            &rom_bits,
            &rom_claims_p,
            (rom_bits.len().trailing_zeros() - 7) as u32,
            &mut to,
        )
        .unwrap();
        let mut tov = Transcript::new("magnetar-m3-romopen");
        crate::pcs::verify_bit_table_claims(
            &rom_claims_v,
            &cm,
            &op,
            (rom_bits.len().trailing_zeros() - 7) as u32,
            &mut tov,
        )
        .unwrap();
        eprintln!(
            "shout: 6 scs, {} mosaic claims, {} rom claims, prove {:?}",
            claims_p.len(),
            rom_claims_p.len(),
            t_prove
        );
        // Tamper: flip a byte in sc0 rounds.
        let mut bad = proof.clone();
        if let Some(r) = bad.scs[0].rounds.first_mut() {
            r[0] = r[0] + F256::ONE;
        }
        let mut tv2 = Transcript::new("magnetar-m3-shout");
        assert!(
            verify_shout(
                &st,
                pc_alloc,
                fetch_alloc,
                pc_code,
                fetch_code,
                0,
                &bad,
                &mut tv2
            )
            .is_err(),
            "tampered shout accepted"
        );
    }
}

pub fn shout_stage_to_bytes(p: &ShoutStageProof) -> Vec<u8> {
    let mut b = Vec::new();
    put_u32(&mut b, p.scs.len() as u32);
    for sc in &p.scs {
        let scb = sc_to_bytes(sc);
        put_u32(&mut b, scb.len() as u32);
        b.extend_from_slice(&scb);
    }
    b
}

pub fn shout_stage_from_bytes(bytes: &[u8]) -> Result<ShoutStageProof, String> {
    let mut sr = SectionReader::new(bytes);
    let n = sr.u32().map_err(|e| e.to_string())? as usize;
    let mut scs = Vec::with_capacity(n);
    for _ in 0..n {
        let m = sr.u32().map_err(|e| e.to_string())? as usize;
        let sub = sr.take(m).map_err(|e| e.to_string())?;
        scs.push(sc_from_bytes(sub)?);
    }
    if !sr.done() {
        return Err("trailing bytes in shout stage".into());
    }
    Ok(ShoutStageProof { scs })
}


#[cfg(test)]
#[path = "shout_j_legacy_tests.rs"]
mod shout_j_legacy_tests;
