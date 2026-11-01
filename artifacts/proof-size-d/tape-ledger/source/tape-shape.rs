pub const AUX_OFF: u32 = 101;
pub const AUX_OFFS: u32 = 102;
pub const AUX_LF: u32 = 103;
/// [removed 2026-10-22, bit-sliced EQM routing] AUX_WPJ = 104 — the one-hot
/// (u, j, q) routing cube. Its G block (2^(log_t+3+lq) bits) OOM-killed
/// output-heavy shapes; the routing now lives in the AUX_EQM components.
pub const AUX_PB8: u32 = 105;
pub const AUX_Q8: u32 = 106;
/// [removed 2026-10-22] AUX_CNT = 107 — the coverage counter bits. S2n
/// states the exactly-once coverage against the PUBLIC want table instead.
pub const AUX_LH: u32 = 108; // (u, l:4) one-hot of tape_len(u)
pub const AUX_OHF: u32 = 109; // (u, m:a_rom) one-hot of pc(u)
/// (u, i:5) — 32-bit zero-extended tape len(u); committed so the value
/// identities (S1v) and the row carry chain (S1c) pin it to the trace.
pub const AUX_LF5: u32 = 110;
/// (u, i:5) — carry-into-bit-i of the integer addition OFF(u) + len(u).
pub const AUX_CL: u32 = 111;
/// (u, j:3, i:5) — carry-into-bit-i of the integer addition OFF(u) + j.
pub const AUX_CJ: u32 = 112;
/// 64-bit zero-extended OFF/OFFS wrappers ((u, i:6)) — the tape-scan
/// twist stage's prior claims are 64-bit value columns with (6+n)
/// geometry; the wrappers carry the same values as the 32-bit tables
/// (tied by S7) at the matching width.
pub const AUX_OFFW: u32 = 113;
pub const AUX_OFFSW: u32 = 114;
/// EQM_k (code AUX_EQM + k, k < lq): (u, j:3, qt:1) table with values
/// eq(qt, qb_k(u,j)) = 1 ⊕ qt ⊕ bit_k(OFF(u)+j) — the bit-sliced routing
/// match tables of the 2026-10-22 redesign (docs/SOUNDNESS.md). log_len =
/// log_t + 4 each; total G growth lq·2^(log_t+4) bits (linear).
pub const AUX_EQM: u32 = 120;

/// Aux components (code, log_len) for (log_t, log_l2); mirrored by the
/// verifier; included in the G mosaic layout after the W segments.
pub fn tape_component_lens(log_t: u32, log_l2: u32) -> Vec<(u32, usize)> {
    let t = log_t as usize;
    let q = log_l2 as usize;
    let mut v = vec![
        (AUX_OFF, t + 5),
        (AUX_OFFS, t + 5),
        (AUX_LF5, t + 5),
        (AUX_CL, t + 5),
        (AUX_PB8, t + 6),
        (AUX_Q8, q + 3),
        (AUX_LH, t + 4),
        (AUX_CJ, t + 8),
        (AUX_OFFW, t + 6),
        (AUX_OFFSW, t + 6),
    ];
    for k in 0..q {
        v.push((AUX_EQM + k as u32, t + 4));
    }
    v
}
pub fn build_tape_tables(
    w_bits: &mspartan::WitnessBits,
    tape_base: usize,
    output: &[u8],
    log_t: u32,
) -> Result<TapeTables, String> {
    let t = 1usize << log_t;
    if w_bits.rows() != t {
        return Err(format!("trace rows {} != T {t}", w_bits.rows()));
    }
    // [scale-memory] packed-bit read with the old `.get(col).unwrap_or(0)`
    // pad semantics (out-of-range columns read 0).
    let wb = |u: usize, col: usize| -> u8 { w_bits.bit_padded(u, col) & 1 };
    let len = |u: usize| -> u64 {
        (0..4)
            .map(|i| (wb(u, tape_base + 64 + i) as u64) << i)
            .sum()
    };
    for u in 0..t {
        if len(u) > 8 {
            return Err(format!("tape_len(u={u}) = {} > 8", len(u)));
        }
    }
    let out_len = output.len();
    let l2 = out_len.max(1).next_power_of_two();
    if t * 8 < out_len {
        return Err("output exceeds total tape capacity".into());
    }
    let log_l2 = l2.trailing_zeros();
    let mut f_off = vec![K::ZERO; t];
    let mut f_offs = vec![K::ZERO; t];
    let mut f_lf = Vec::with_capacity(t);
    let mut acc = 0u64;
    for u in 0..t {
        f_off[u] = K(acc as u128);
        f_lf.push(K(len(u) as u128));
        acc += len(u);
        f_offs[u] = K(acc as u128);
    }
    if acc as usize != out_len {
        return Err(format!(
            "trace tape emits {acc} bytes, public output is {out_len}"
        ));
    }
    // Carry residuals for the field-valued integer-successor identities.
    let f_rl: Vec<K> = (0..t)
        .map(|u| carry_residual(f_off[u].0 as u64, f_lf[u].0 as u64))
        .collect();
    let mut f_rj = vec![K::ZERO; t * 8];
    for u in 0..t {
        for j in 0..8usize {
            f_rj[u + (j << log_t as usize)] = carry_residual(f_off[u].0 as u64, j as u64);
        }
    }
    // Carry-BIT tables (committed): cl[u][i] = carry into bit i of
    // OFF(u) + len(u); cj[u][j][i] = carry into bit i of OFF(u) + j.
    let maj3 = |a: u64, b: u64, c: u64| (a & b) | (a & c) | (b & c);
    let mut cl = msumcheck::BitTab::zeroed(t * 32);
    for u in 0..t {
        let a = f_off[u].0 as u64;
        let b = f_lf[u].0 as u64;
        let mut c = 0u64;
        for i in 0..32usize {
            if c & 1 == 1 {
                cl.set_bit(u + (i << log_t as usize));
            }
            c = maj3((a >> i) & 1, (b >> i) & 1, c);
        }
    }
    let mut cj = msumcheck::BitTab::zeroed(t * 8 * 32);
    for u in 0..t {
        for j in 0..8usize {
            let a = f_off[u].0 as u64;
            let jj = j as u64;
            let mut c = 0u64;
            for i in 0..32usize {
                if c & 1 == 1 {
                    cj.set_bit(u + (j << log_t as usize) + (i << (log_t as usize + 3)));
                }
                c = maj3((a >> i) & 1, (jj >> i) & 1, c);
            }
        }
    }
    let _ = &f_rl;
    let _ = &f_rj;
    // [bit-sliced EQM routing, 2026-10-22] The one-hot (u, j, q) WPJ table
    // is GONE with its 2^(log_t+3+lq)-bit G block. The routing lives in
    // lq eq-match components EQM_k(u, j, qt:1) = 1 ⊕ qt ⊕ qb_k(u,j),
    // qb_k = bit k of OFF(u)+j (own layout idx = u | j<<lt | qt<<(lt+3));
    // S4b pins them to OFF/j/CJ, S2n/S3n use them as the eq(q, qb(u,j))
    // match factors (docs/SOUNDNESS.md "TAPE BIT-SLICED EQM ROUTING").
    let mut eqm: Vec<std::sync::Arc<msumcheck::BitTab>> = Vec::with_capacity(log_l2 as usize);
    for k in 0..log_l2 as usize {
        let mut t8 = msumcheck::BitTab::zeroed(t * 8 * 2);
        for u in 0..t {
            for j in 0..8usize {
                let qb = ((f_off[u].0 as u64 + j as u64) >> k) & 1;
                let base = u + (j << log_t as usize);
                if qb == 0 {
                    t8.set_bit(base); // qt = 0
                }
                if qb == 1 {
                    t8.set_bit(base + (1usize << (log_t as usize + 3))); // qt = 1
                }
            }
        }
        eqm.push(std::sync::Arc::new(t8));
    }
    let cbits = (log_t as usize + 4).next_power_of_two();
    // Component layout: idx = low + (i << low_vars) (low var is the LSB).
    let enc_bits = |vals: &[u64], per: usize, low_vars: u32| -> msumcheck::BitTab {
        let mut b = msumcheck::BitTab::zeroed(vals.len() * per);
        for (u, &v) in vals.iter().enumerate() {
            for i in 0..per {
                if (v >> i) & 1 == 1 {
                    b.set_bit(u + (i << low_vars));
                }
            }
        }
        b
    };
    let mut q8 = msumcheck::BitTab::zeroed(l2 * 8);
    for (q, ob) in output.iter().enumerate() {
        for b in 0..8 {
            if (ob >> b) & 1 == 1 {
                q8.set_bit(q + (b << log_l2));
            }
        }
    }
    let mut pb8 = msumcheck::BitTab::zeroed(t * 64);
    for u in 0..t {
        for col in 0..64 {
            if wb(u, tape_base + col) == 1 {
                pb8.set_bit(u + (col << log_t));
            }
        }
    }
    let mut lh = msumcheck::BitTab::zeroed(t * 16);
    for u in 0..t {
        for l in 0..16usize {
            if len(u) as usize == l {
                lh.set_bit(u + (l << log_t));
            }
        }
    }
    let mut bits = vec![
        std::sync::Arc::new(enc_bits(
            &f_off.iter().map(|k| k.0 as u64).collect::<Vec<_>>(),
            32,
            log_t,
        )),
        std::sync::Arc::new(enc_bits(
            &f_offs.iter().map(|k| k.0 as u64).collect::<Vec<_>>(),
            32,
            log_t,
        )),
        std::sync::Arc::new(enc_bits(
            &f_lf.iter().map(|k| k.0 as u64).collect::<Vec<_>>(),
            32,
            log_t,
        )),
        std::sync::Arc::new(cl),
        std::sync::Arc::new(pb8),
        std::sync::Arc::new(q8),
        std::sync::Arc::new(lh),
        std::sync::Arc::new(cj),
        std::sync::Arc::new(enc_bits(
            &f_off.iter().map(|k| k.0 as u64).collect::<Vec<_>>(),
            64,
            log_t,
        )),
        std::sync::Arc::new(enc_bits(
            &f_offs.iter().map(|k| k.0 as u64).collect::<Vec<_>>(),
            64,
            log_t,
        )),
    ];
    bits.extend(eqm);
    Ok(TapeTables {
        log_t,
        log_l2,
        output: output.to_vec(),
        bits,
        out_len,
        f_off,
        f_offs,
        f_lf,
        f_rl,
        f_rj,
    })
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

/// Verify: replay rounds (FS), rebuild the closing value from claimed
/// factor finals, check public finals against the lazy verifier tables at
/// rho, and emit Base claims as (component, rho-prefix point, value).
/// Round r must carry exactly d_r+1 coefficients with d_r the public
/// per-round degree schedule (RS-0; the prover emits the same tight
/// polynomials — coefficients above d_r are zero).
pub fn sc_verify(
    spec_kinds: &[Vec<FacKind>],
    num_vars: usize,
    rom_cube_vars: usize,
    claim: F256,
    domv: u32,
    public_tabs: &[PubTab],
    proof: &ScProof,
    ts: &mut Transcript,
    tape_map: Option<(u32, usize, usize, usize)>, // (seg code, lt, lq, alloc)
) -> Result<(Vec<F256>, Vec<(u32, Vec<F256>, F256)>), String> {
    let total_factors: usize = spec_kinds.iter().map(|p| p.len()).sum();
    if proof.finals.len() != total_factors {
        return Err(format!(
            "finals {} != factors {total_factors}",
            proof.finals.len()
        ));
    }
    let mut rebuilt = F256::ZERO;
    let mut fi = 0usize;
    let mut base_occ: Vec<(u32, Vec<usize>, usize)> = Vec::new(); // (code, pos, flat idx)
    for prod in spec_kinds {
        let mut acc = F256::ONE;
        for k in prod {
            let v = proof.finals[fi];
            if let FacKind::Base(code, pos) = k {
                base_occ.push((*code, pos.clone(), fi));
            }
            if matches!(k, FacKind::Rom) {
                base_occ.push((999, (0..rom_cube_vars).collect(), fi));
            }
            acc = acc * v;
            fi += 1;
        }
        rebuilt = rebuilt + acc;
    }
    let rdegs = sc_round_degs(spec_kinds, num_vars, rom_cube_vars, public_tabs);
    let rho = msumcheck::verify_sched(
        claim,
        &proof.rounds,
        &rdegs,
        rebuilt,
        &mut TsBridge(ts),
        domv,
    )
    .map_err(|e| format!("sumcheck: {e:?}"))?;
    // Public finals: fold the verifier table at rho.
    let mut pi = 0usize;
    let mut fj = 0usize;
    for prod in spec_kinds {
        for k in prod {
            let v = proof.finals[fj];
            fj += 1;
            if matches!(k, FacKind::Public) {
                let tab = &public_tabs[pi];
                pi += 1;
                if tab.eval(&rho) != v {
                    return Err(format!(
                        "public factor final mismatch (public #{pi}, rho {})",
                        rho.len()
                    ));
                }
            }
        }
    }
    let mut claims: Vec<(u32, Vec<F256>, F256)> = base_occ
        .into_iter()
        .map(|(code, pos, idx)| {
            let pt: Vec<F256> = pos.iter().map(|&p| rho[p]).collect();
            (code, pt, proof.finals[idx])
        })
        .collect();
    Ok((rho, claims))
pub struct TapeStage {
    pub lt: usize,
    pub lq: usize,
    pub cbits: usize,
    pub out_len: usize,
}

impl TapeStage {
    pub fn new(log_t: u32, log_l2: u32, out_len: usize) -> TapeStage {
        TapeStage {
            lt: log_t as usize,
            lq: log_l2 as usize,
            cbits: (log_t as usize + 4).next_power_of_two(),
            out_len,
        }
    }

    // cubes
    fn c_u(&self) -> usize {
