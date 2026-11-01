}

fn aux_code_base(regs: bool) -> u32 {
    if regs {
        AUX_OH_RS1
    } else {
        AUX_OH_RAMR
    }
}

// ─── twist stage verify (structure-only instances; mirrors the prove order) ──

pub fn twist_stage_verify(
    tr: &mut Transcript,
    params: &TwistStageParams,
    prior_codes: &[u32],
    proof: &TwistStageProof,
) -> Result<Vec<StageClaim>, String> {
    let _d0 = DRAW_COUNT.with(|c| c.replace(0));
    let (a, d, n, p) = (params.a, params.d, params.n, params.p);
    if d == 0 || a == 0 || a % d != 0 || a > 27 || n > 24 || p > 2 {
        return Err("unsupported Twist geometry".into());
    }
    validate_shape(proof, a, d, n, p)?;
    let w = a / d;
    if proof.prior.len() != p + 1 || proof.i2.len() != p || proof.i1.len() != p + 1 {
        return Err("identity proof count".into());
    }
    if prior_codes.len() != p + 1 {
        return Err("prior code count".into());
    }
    tr.absorb_bytes(dom::TWIST, b"Magnetar/Twist/F256/v2");
    let q = challenge_vec(tr, dom::TWIST, 6);
    let r_j = challenge_vec(tr, dom::TWIST, n);
    // The codec serializes the prover's q/r_j as echoes; the verifier
    // REDRAWS them — a mismatching echo (malleable encoding: a byte flip
    // the verifier would otherwise ignore) must reject loudly.
    if proof.q != q {
        return Err("twist stage: echoed q ≠ redrawn challenge".into());
    }
    if proof.r_j != r_j {
        return Err("twist stage: echoed r_j ≠ redrawn challenge".into());
    }
    absorb_flds(tr, dom::TWIST, &proof.prior);
    let wts = col_weights(&q);
    for (s, x) in proof.i2.iter().enumerate() {
        let inst = i2_inst_v(a, d, n, &r_j, proof.prior[s]);
        let rho =
            sc_verify_bound(tr, dom::TWIST, &inst, &x.sc).map_err(|e| format!("I2[{s}]: {e}"))?;
        if rho != x.rho {
            return Err("I2 ρ* mismatch".into());
        }
    }
    {
        let inst = i3_inst_v(a, d, n, &r_j, proof.prior[p]);
        let rho =
            sc_verify_bound(tr, dom::TWIST, &inst, &proof.i3.sc).map_err(|e| format!("I3: {e}"))?;
        if rho != proof.i3.rho {
            return Err("I3 ρ* mismatch".into());
        }
    }
    let mut src_points: Vec<Vec<K>> = proof.i2.iter().map(|x| x.rho.clone()).collect();
    src_points.push(proof.i3.rho.clone());
    let mut iota_seen = 0usize;
    for (k, x) in proof.i1.iter().enumerate() {
        let r_k = &src_points[k][..a];
        let r_jd = &src_points[k][a..];
        // G(j') = LT̂(j'-bits, r_jd) is ALREADY multilinear in its first
        // argument, so the MLE of the materialized g_table at the sumcheck
        // point is exactly lt_mle(point, r_jd) — O(n) closed form instead
        // of an O(2^n) table build + O(2^n) fold per discharger (the old
        // form was the dominant per-T verify term of this stage; the check
        // is IDENTICAL — see tests::g_table_closed_form_equivalence).
        let gclaim = x.claim(d)?;
        if gclaim != lt_mle(&x.rho[a..], r_jd) {
            return Err("I1 G claim ≠ closed form".into());
        }
        let vsv = if k < p {
            proof.i2[k].claim(d)?
        } else {
            proof.i3.claim(d)?
        };
        let m0 = if params.regs {
            let mut e: K = K::ONE;
            for (t2, &rk) in r_k.iter().enumerate() {
                e = mul(
                    e,
                    add(add(1, rk), ((twist::REG_SP_INDEX >> t2) & 1) as u128),
                );
            }
            mul(e, compress(&wts, twist::REG_SP_WORD))
        } else {
            if iota_seen >= proof.ram0_iota.len() {
                return Err("Î message missing".into());
            }
            let iota = proof.ram0_iota[iota_seen];
            iota_seen += 1;
            absorb_fld(tr, dom::TWIST, iota);
            let lw = params.log_words.min(a);
            let mut tail: K = K::ONE;
            for i in lw..a {
                tail = mul(tail, add(1, r_k[i]));
            }
            mul(tail, iota)
        };
        let inst = i1_inst_v(a, d, n, r_k, add(vsv, m0));
        let rho =
            sc_verify_bound(tr, dom::TWIST, &inst, &x.sc).map_err(|e| format!("I1[{k}]: {e}"))?;
        if rho != x.rho {
            return Err("I1 ρ* mismatch".into());
        }
    }
    if iota_seen != proof.ram0_iota.len() {
        return Err("Î message count mismatch".into());
    }
    let mut incw_points: Vec<Vec<K>> = vec![proof.i3.rho[a..].to_vec()];
    for x in &proof.i1 {
        incw_points.push(x.rho[a..].to_vec());
    }
    let incw_vals: Vec<K> = {
        let mut v = vec![proof.i3.claim(d + 1)?];
        for x in &proof.i1 {
            v.push(x.claim(d + 1)?);
        }
        v
    };
    if proof.incw_bits.len() != incw_points.len() {
        return Err("IncW bit-claim count mismatch".into());
    }
    for (k, bits) in proof.incw_bits.iter().enumerate() {
        if bits.len() != 64 {
            return Err("IncW bit width".into());
        }
        absorb_flds(tr, dom::TWIST, bits);
        let chk: K = bits
            .iter()
            .zip(wts.iter())
            .fold(K::ZERO, |acc, (b, wt)| add(acc, mul(*wt, *b)));
        if chk != incw_vals[k] {
            return Err("IncW eq-weight check failed".into());
        }
    }
    if params.regs {
        if proof.fresh.is_some() || proof.fresh_pts.is_some() {
            return Err("regs must not emit a fresh claim".into());
        }
    } else {
        let (v, bits) = proof
            .fresh
            .as_ref()
            .ok_or("RAM must emit the fresh claim")?;
        let (fq, fj) = proof.fresh_pts.as_ref().ok_or("RAM fresh points")?;
        // NOTE: the verifier draws fq/fj AFTER the incw bits — mirror order:
        // the prove order draws them here.
        let fq2 = challenge_vec(tr, dom::TWIST, 6);
        let fj2 = challenge_vec(tr, dom::TWIST, n);
        if fq2 != *fq || fj2 != *fj {
            return Err("fresh point mismatch".into());
        }
        absorb_fld(tr, dom::TWIST, *v);
        absorb_flds(tr, dom::TWIST, bits);
        if bits.len() != 64 {
            return Err("fresh bit width".into());
        }
        let packed = bits
            .iter()
            .enumerate()
            .fold(K::ZERO, |a, (i, &b)| add(a, mul(field(1u128 << i), b)));
        if packed != *v {
            return Err("fresh packed encoding mismatch".into());
        }
    }
    if proof.onehot.len() != p + 1 || proof.nonempty.len() != p + 1 || proof.bitbind.len() != p + 1
    {
        return Err("sequence count mismatch".into());
    }
    for si in 0..=p {
        if proof.onehot[si].len() != d || proof.nonempty[si].len() != d {
            return Err("∆⋆/nonempty component count".into());
        }
        for oh in &proof.onehot[si] {
            onehot_verify(tr, w, n, oh).map_err(|e| format!("∆⋆[{si}]: {e}"))?;
        }
        for ne in &proof.nonempty[si] {
            nonempty_verify(tr, w, n, ne).map_err(|e| format!("nonempty[{si}]: {e}"))?;
        }
        let bb = &proof.bitbind[si];
        let rho = challenge_vec(tr, dom::TWIST, n);
        absorb_flds(tr, dom::TWIST, &bb.bits);
        let gamma = challenge_vec(tr, dom::TWIST, a);
        if gamma != bb.gamma {
            return Err("γ mismatch".into());
        }
        if bb.bits.len() != a {
            return Err("bit count mismatch".into());
        }
        let claim: K = bb
            .bits
            .iter()
            .zip(bb.gamma.iter())
            .fold(K::ZERO, |acc, (v, g)| add(acc, mul(*v, *g)));
        let inst = bitbind_inst_v(a, d, n, &rho, claim);
        let got = sc_verify_bound(tr, dom::TWIST, &inst, &bb.sc.sc)
            .map_err(|e| format!("bitbind[{si}]: {e}"))?;
        if got != bb.sc.rho {
            return Err("bitbind ρ* mismatch".into());
        }
        let wclaim = bb.sc.claim(d)?;
        let closed: K = got
            .iter()
            .zip(gamma.iter())
            .fold(K::ZERO, |acc, (r, g)| add(acc, mul(*r, *g)));
        if wclaim != closed {
            return Err("W claim ≠ Σ γ_t ρ*_t".into());
        }
    }
    // Derive the same claim list as the prover (points/values from the proof).
    // Component codes follow the prover's comp_reg numbering: sequence s
    // (reads 0..p-1, write = p) owns comp codes base + s*d + i. I2[s] runs
    // over read seq s; I3 and every I1 run over the WRITE sequence (p).
    let comp_base = aux_code_base(params.regs);
    let inc_code = params.inc_code;
