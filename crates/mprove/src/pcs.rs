//! STEP D: the MosaicPCS argument binding the Virtual-Spartan segment
//! claims to ONE commitment cm_G of the packed witness.
//!
//! Geometry: the committed G is the mosaic of the witness segments over the
//! full (instances x columns) bit cube. Component i = marith segment i's
//! sub-table, bits indexed `j = col + (u << log_len_i)` (instance-major);
//! its MLE at the LSB-first point `[rcol, rinst]` is exactly the VS claim
//! value v_seg[i] (VS computes eq(rinst,·)-fold of the segment rows then
//! evaluates at rcol). The mosaic layout is a deterministic function of
//! (a_rom, log_t): component log-len = log_q + segment alloc, l via
//! [`mosaic_layout_for`]; both sides derive it identically.
//!
//! Transcript order (statement absorbed before any challenge, both sides):
//!   dom::PCS <- cm_G; dom::MOSAIC <- (i, r_i, v_i) per claim;
//!   then mosaic::prove_batch -> ringswitch -> ONE evalarg open.

use crate::wire::{put_field, put_fields, put_u32, SectionReader};
use mfield::tower256::F256;
use mfield::K;
use mhash::dom;
use mhash::transcript::Transcript;
use mpcs::commit::LigeritoParams;
use mpcs::evalarg::{verify as lig_verify, LigeritoProof, LigeritoProver};
use mpcs::mosaic::{
    build_g, prove_batch as mosaic_prove_batch, verify_batch as mosaic_verify_batch, BatchOutput,
    MosaicLayout,
};
use mpcs::params::params_for_log_len;
use mpcs::ringswitch::{
    check_ringswitch, prove_ringswitch_with_rho, RingSwitchProof, PACK_VARS,
};
use mpoly::PolyId;

/// The deterministic mosaic layout for (a_rom, log_t, log_l2?): one
/// component per REAL marith segment (log_len = log_q + seg alloc), plus
/// the tape aux components when `log_l2` is given. l = the smallest
/// l >= log_q + log_cols at which the greedy suffix assignment fits.
/// Returns (layout, component codes (SegId codes then AUX codes >= 100), l).
pub fn mosaic_layout_for(
    a_rom: u32,
    log_t: u32,
    extra: &[(u32, usize)], // (component code, log_len) after segments
) -> Result<(MosaicLayout, Vec<u32>, usize), String> {
    let layout = marith::layout::Layout::new(a_rom, 30, log_t);
    let base_l = log_t as usize + layout.log_total_cols() as usize;
    let mut comp_lens: Vec<usize> = layout
        .segs
        .iter()
        .map(|s| log_t as usize + s.alloc.trailing_zeros() as usize)
        .collect();
    let mut codes: Vec<u32> = layout.segs.iter().map(|s| s.id.code()).collect();
    for (code, len) in extra {
        comp_lens.push(*len);
        codes.push(*code);
    }
    let mut l = base_l;
    loop {
        if let Ok(ml) = MosaicLayout::with_log_len(&comp_lens, l) {
            return Ok((ml, codes, l));
        }
        if l >= base_l + 2 || l >= 62 {
            return Err(format!(
                "mosaic layout does not close for a_rom={a_rom} log_t={log_t} at l={l}"
            ));
        }
        l += 1;
    }
}

/// Pack the per-segment witness bit tables from the marith trace, plus the
/// tape aux bit tables when given. Segment i's component covers columns
/// [base, base+2^alloc) (alloc-wide subcube, intra-seg padding zero).
pub fn g_components(
    w_bits: &[Vec<u8>],
    a_rom: u32,
    log_t: u32,
    extra: &[(u32, Vec<u8>)], // (component code, bit table) appended after segments
) -> Result<(Vec<Vec<u8>>, Vec<u32>), String> {
    let layout = marith::layout::Layout::new(a_rom, 30, log_t);
    let q = 1usize << log_t;
    if w_bits.len() != q {
        return Err(format!(
            "trace has {} rows, expected q = 2^{log_t}",
            w_bits.len()
        ));
    }
    let mut comps = Vec::with_capacity(layout.segs.len());
    for spec in &layout.segs {
        let log_len = spec.alloc.trailing_zeros() as usize;
        let base = spec.base as usize;
        let mut bits = vec![0u8; q << log_len];
        for (u, row) in w_bits.iter().enumerate() {
            if row.len() < base + (1usize << log_len) {
                return Err("trace row narrower than segment subcube".into());
            }
            bits[u << log_len..(u + 1) << log_len]
                .copy_from_slice(&row[base..base + (1usize << log_len)]);
        }
        comps.push(bits);
    }
    let mut codes: Vec<u32> = layout.segs.iter().map(|s| s.id.code()).collect();
    for (code, b) in extra {
        if !b.len().is_power_of_two() || b.len() < 2 {
            return Err(format!("extra table {code} len {} not pow2", b.len()));
        }
        comps.push(b.clone());
        codes.push(*code);
    }
    Ok((comps, codes))
}

/// [D6-boundary] The mosaic / ringswitch / Ligerito stack (mpcs) still runs
/// over K points and values; VS and stage claims are F256 per D6. Claims
/// that live in the canonical K image pass through; anything else is a LOUD
/// error until the pcs F256 sweep lands (pages/magnetar-rust/core/m3-f256-sweep.md).
pub fn claim_to_k(i: usize, r: &[F256], v: F256) -> Result<(usize, Vec<K>, K), String> {
    let rk: Vec<K> = r
        .iter()
        .map(|&x| x.to_k().ok_or_else(|| "claim point outside the K image (pcs F256 sweep pending)".to_string()))
        .collect::<Result<_, _>>()?;
    let vk = v
        .to_k()
        .ok_or_else(|| "claim value outside the K image (pcs F256 sweep pending)".to_string())?;
    Ok((i, rk, vk))
}

/// Canonical claim order (deterministic across prover/verifier): sort by
/// component, then point/value bytes.
fn canonicalize(claims: &mut Vec<(usize, Vec<F256>, F256)>) {
    claims.sort_by(|a, b| {
        let ka = (a.0, a.1.iter().map(|k| k.canonical_bytes()).collect::<Vec<_>>(), a.2.canonical_bytes());
        let kb = (b.0, b.1.iter().map(|k| k.canonical_bytes()).collect::<Vec<_>>(), b.2.canonical_bytes());
        ka.cmp(&kb)
    });
}

/// 128 bits per K element, LSB-first (matches mpcs::ringswitch::pack_bits).
fn pack_bits(bits: &[u8]) -> Vec<K> {
    assert_eq!(bits.len() % 128, 0);
    bits.chunks_exact(128)
        .map(|c| {
            let mut v = 0u128;
            for (j, &b) in c.iter().enumerate() {
                if b & 1 == 1 {
                    v |= 1u128 << j;
                }
            }
            K(v)
        })
        .collect()
}

fn unpack_bits(packed: &[K], n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        out.push(((packed[i / 128].0 >> (i % 128)) & 1) as u8);
    }
    out
}

/// Convert a VS VirtualClaim (point = [rinst, rcol]) into a mosaic component
/// claim (i, r_i = [rcol, rinst], v_i) LSB-first.
pub fn vs_claim_to_component(
    codes: &[u32],
    log_t: u32,
    claim: &mpoly::VirtualClaim,
) -> Result<(usize, Vec<F256>, F256), String> {
    let code = match claim.poly {
        PolyId::Segment(c) => c,
        other => return Err(format!("not a segment claim: {other:?}")),
    };
    let i = codes
        .iter()
        .position(|&c| c == code)
        .ok_or_else(|| format!("segment code {code} not a real component"))?;
    let s = log_t as usize;
    let rinst = &claim.point[..s];
    let rcol = &claim.point[s..];
    let mut r = Vec::with_capacity(claim.point.len());
    r.extend_from_slice(rcol);
    r.extend_from_slice(rinst);
    Ok((i, r, claim.value))
}

/// The full PCS argument payload (SECTION_MOSAIC body).
pub struct PcsProof {
    pub cm_g: [u8; 32],
    pub batch: BatchOutput,
    pub rs: RingSwitchProof,
    pub lig: LigeritoProof,
}

/// Prover side. `ts` must be the SAME transcript object the VS stage used
/// (stage order binding); the statement (cm_G + claims) is absorbed here.
pub fn prove_pcs(
    w_bits: &[Vec<u8>],
    a_rom: u32,
    log_t: u32,
    extra: &[(u32, Vec<u8>)],
    vs_claims: &[mpoly::VirtualClaim],
    stage_claims: &[(u32, Vec<F256>, F256)],
    ts: &mut Transcript,
) -> Result<PcsProof, String> {
    let (comps, codes) = g_components(w_bits, a_rom, log_t, extra)?;
    let lens: Vec<(u32, usize)> = extra.iter().map(|(c, b)| (*c, b.len().trailing_zeros() as usize)).collect();
    let (ml, codes2, l) = mosaic_layout_for(a_rom, log_t, &lens)?;
    debug_assert_eq!(codes, codes2);
    let mut claims: Vec<(usize, Vec<F256>, F256)> = vs_claims
        .iter()
        .map(|c| vs_claim_to_component(&codes, log_t, c))
        .collect::<Result<_, _>>()?;
    for &(code, ref pt, v) in stage_claims {
        let i = codes
            .iter()
            .position(|&c| c == code)
            .ok_or_else(|| format!("stage claim on unknown component {code}"))?;
        claims.push((i, pt.clone(), v));
    }
    canonicalize(&mut claims);
    #[cfg(test)]
    {
        let s = log_t as usize;
        for c in vs_claims {
            let (i, pt, v) = vs_claim_to_component(&codes, log_t, c)?;
            let tab: Vec<K> = comps[i].iter().map(|&b| K((b & 1) as u128)).collect();
            let got = mpoly::mle_eval256(&tab, &pt);
            assert_eq!(got, v, "FALSE VS claim on comp {i}");
        }
        let _ = s;
        for (i, pt, v) in &claims {
            let tab: Vec<K> = comps[*i].iter().map(|&b| K((b & 1) as u128)).collect();
            let got = mpoly::mle_eval256(&tab, pt);
            assert_eq!(
                got, *v,
                "FALSE claim: comp {i} (code {}) pt_len {} pt {:?} comp16 {:?}",
                codes[*i],
                pt.len(),
                pt.iter().map(|k| k.canonical_bytes()).collect::<Vec<_>>(),
                &comps[*i][..16.min(comps[*i].len())]
            );
        }
    }
    let kclaims: Vec<(usize, Vec<K>, K)> = claims
        .iter()
        .map(|(i, r, v)| claim_to_k(*i, r, *v))
        .collect::<Result<_, _>>()?;
    let g_bits = build_g(&ml, &comps.iter().map(|c| c.as_slice()).collect::<Vec<_>>());
    let p_g = pack_bits(&g_bits);
    if l < PACK_VARS {
        return Err(format!("packed table too small for ring switch (l={l})"));
    }
    let params = params_for_log_len((l - PACK_VARS) as u32);
    let (cm_g, matrix) = mpcs::commit::commit(&p_g, &params);
    // Statement absorb (F256 framing: 32-byte lo||hi per field, D6).
    ts.absorb_bytes(dom::PCS, &cm_g);
    for (i, r_i, v_i) in &claims {
        ts.absorb_u32(dom::MOSAIC, *i as u32);
        for &r in r_i.iter() {
            ts.absorb_field256(dom::MOSAIC, r);
        }
        ts.absorb_field256(dom::MOSAIC, *v_i);
    }
    let batch = mosaic_prove_batch(ts, &ml, &g_bits, &kclaims);
    let (rs, rho) = prove_ringswitch_with_rho(ts, &g_bits, &batch.r_G, batch.v_G);
    let mut prover = LigeritoProver::with_matrix(params, p_g, matrix);
    let lig = prover.open(ts, &rho, rs.final_value);
    Ok(PcsProof {
        cm_g,
        batch,
        rs,
        lig,
    })
}

/// Jailed verifier side: rebuild the layout, absorb the statement, replay
/// and check EVERY round message down to the Ligerito argument.
pub fn verify_pcs(
    a_rom: u32,
    log_t: u32,
    extra: &[(u32, usize)],
    vs_claims: &[mpoly::VirtualClaim],
    stage_claims: &[(u32, Vec<F256>, F256)],
    proof: &PcsProof,
    ts: &mut Transcript,
) -> Result<(), String> {
    let (ml, codes, l) = mosaic_layout_for(a_rom, log_t, extra)?;
    let mut claims: Vec<(usize, Vec<F256>, F256)> = vs_claims
        .iter()
        .map(|c| vs_claim_to_component(&codes, log_t, c))
        .collect::<Result<_, _>>()?;
    for &(code, ref pt, v) in stage_claims {
        let i = codes
            .iter()
            .position(|&c| c == code)
            .ok_or_else(|| format!("stage claim on unknown component {code}"))?;
        claims.push((i, pt.clone(), v));
    }
    canonicalize(&mut claims);
    #[cfg(test)]
    {
        let lens: Vec<(usize, usize, [u8; 32])> = claims
            .iter()
            .map(|(i, p, v)| (*i, p.len(), v.canonical_bytes()))
            .collect();
        eprintln!("VCLAIMS {lens:?}");
    }
    let kclaims: Vec<(usize, Vec<K>, K)> = claims
        .iter()
        .map(|(i, r, v)| claim_to_k(*i, r, *v))
        .collect::<Result<_, _>>()?;
    if claims.len() < ml.n_components() {
        return Err(format!(
            "{} claims for {} components",
            claims.len(),
            ml.n_components()
        ));
    }
    let params = params_for_log_len((l - PACK_VARS) as u32);
    ts.absorb_bytes(dom::PCS, &proof.cm_g);
    for (i, r_i, v_i) in &claims {
        ts.absorb_u32(dom::MOSAIC, *i as u32);
        for &r in r_i.iter() {
            ts.absorb_field256(dom::MOSAIC, r);
        }
        ts.absorb_field256(dom::MOSAIC, *v_i);
    }
    mosaic_verify_batch(ts, &ml, &kclaims, &proof.batch.round_msgs, proof.batch.v_G)
        .map_err(|e| format!("mosaic batch: {e}"))?;
    let (rho, vstar) = check_ringswitch(ts, &proof.batch.r_G, proof.batch.v_G, &proof.rs)
        .map_err(|e| format!("ring switch: {e}"))?;
    if !lig_verify(&params, &proof.cm_g, &rho, vstar, &proof.lig, ts) {
        return Err("Ligerito eval argument rejected".into());
    }
    Ok(())
}

// ---- SECTION_MOSAIC codec ----

pub fn pcs_proof_to_bytes(p: &PcsProof, log_t: u32, a_rom: u32, extra: &[(u32, usize)]) -> Vec<u8> {
    let (_, _, l) = mosaic_layout_for(a_rom, log_t, extra).expect("layout known at encode time");
    let params = params_for_log_len((l - PACK_VARS) as u32);
    let mut b = Vec::new();
    b.extend_from_slice(&p.cm_g);
    put_fields(&mut b, &p.batch.r_G);
    put_field(&mut b, p.batch.v_G);
    put_u32(&mut b, p.batch.round_msgs.len() as u32);
    for m in &p.batch.round_msgs {
        put_fields(&mut b, m);
    }  // each is [K; 3]
    let rs = p.rs.to_bytes();
    put_u32(&mut b, rs.len() as u32);
    b.extend_from_slice(&rs);
    let lig = p.lig.to_bytes(&params);
    put_u32(&mut b, lig.len() as u32);
    b.extend_from_slice(&lig);
    b
}

pub fn pcs_proof_from_bytes(
    bytes: &[u8],
    log_t: u32,
    a_rom: u32,
    extra: &[(u32, usize)],
) -> Result<PcsProof, String> {
    let (_, _, l) = mosaic_layout_for(a_rom, log_t, extra)?;
    let params = params_for_log_len((l - PACK_VARS) as u32);
    let mut sr = SectionReader::new(bytes);
    let mut take = |sr: &mut SectionReader, n: usize| -> Result<Vec<u8>, String> {
        sr.take(n).map(<[u8]>::to_vec).map_err(|e| e.to_string())
    };
    let cm_g: [u8; 32] = take(&mut sr, 32)?.try_into().unwrap();
    let ml = mosaic_layout_for(a_rom, log_t, extra)?.0;
    let nr = ml.l();
    let r_g = sr.fields(nr).map_err(|e| e.to_string())?;
    let v_g = sr.field().map_err(|e| e.to_string())?;
    let n = sr.u32().map_err(|e| e.to_string())? as usize;
    let mut round_msgs: Vec<[K; 3]> = Vec::with_capacity(n);
    for _ in 0..n {
        let m: [K; 3] = sr
            .fields(3)
            .map_err(|e| e.to_string())?
            .try_into()
            .unwrap();
        round_msgs.push(m);
    }
    let rs_len = sr.u32().map_err(|e| e.to_string())? as usize;
    let rs_b = take(&mut sr, rs_len)?;
    let rs = RingSwitchProof::from_bytes(&rs_b).ok_or("ring switch decode")?;
    let lig_len = sr.u32().map_err(|e| e.to_string())? as usize;
    let lig_b = take(&mut sr, lig_len)?;
    let lig = LigeritoProof::from_bytes(&lig_b, &params).ok_or("ligerito decode")?;
    if !sr.done() {
        return Err("trailing bytes in Mosaic section".into());
    }
    Ok(PcsProof {
        cm_g,
        batch: BatchOutput {
            r_G: r_g,
            v_G: v_g,
            round_msgs,
        },
        rs,
        lig,
    })
}

/// Rebuild the packed table bits from a witness (debug oracle: used by tests
/// and the ledger value replayer).
pub fn packed_witness(w_bits: &[Vec<u8>], a_rom: u32, log_t: u32) -> Result<Vec<K>, String> {
    let (comps, _) = g_components(w_bits, a_rom, log_t, &[])?;
    let (ml, _, l) = mosaic_layout_for(a_rom, log_t, &[])?;
    let g_bits = build_g(&ml, &comps.iter().map(|c| c.as_slice()).collect::<Vec<_>>());
    debug_assert_eq!(g_bits.len(), 1usize << l);
    Ok(pack_bits(&g_bits))
}

#[allow(dead_code)]
fn _unpack_marker(p: &[K]) -> Vec<u8> {
    unpack_bits(p, p.len() * 128)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol3::{build_vs, prove_vs, verify_vs};

    fn load_fib() -> mvm::elf::Program {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../guests/committed/fibonacci.elf"),
        )
        .expect("committed fibonacci.elf");
        mvm::elf::load(&bytes).expect("load")
    }

    #[test]
    fn component_geometry_matches_vs_claims() {
        // For every segment: MLE(component bits, [rcol, rinst]) == v_seg.
        let prog = load_fib();
        let input = [0u8; 32];
        let sys = build_vs(&prog, &input, 1 << 13).expect("build_vs");
        let mut ts = Transcript::new("magnetar-m3");
        let (proof, _) = prove_vs(&sys, &input, &mut ts).expect("prove_vs");
        let claims = {
            let mut ts_v = Transcript::new("magnetar-m3");
            verify_vs(sys.a_rom, sys.log_t, &input, &proof, &mut ts_v).expect("verify_vs")
        };
        let (comps, codes) =
        g_components(&sys_w_bits(&sys), sys.a_rom, sys.log_t, &[]).unwrap();
        for claim in &claims {
            let (i, r, v) = vs_claim_to_component(&codes, sys.log_t, claim).unwrap();
            let bits_k: Vec<K> = comps[i].iter().map(|&b| K((b & 1) as u128)).collect();
            assert_eq!(
                mpoly::mle_eval256(&bits_k, &r),
                v,
                "component {i} (seg {:?}) MLE != VS claim",
                marith::layout::SegId::from_code(codes[i])
            );
        }
        drop(proof);
    }

    fn sys_w_bits(sys: &crate::protocol3::VsSystem) -> Vec<Vec<u8>> {
        // The K-valued rows back to bits (only used to exercise g_components
        // on the same data the trace produced).
        sys.w_rows
            .iter()
            .map(|r| r.iter().map(|k| (k.0 & 1) as u8).collect())
            .collect()
    }

    #[test]
    fn fibonacci_vs_pcs_roundtrip_and_tamper() {
        let prog = load_fib();
        let input = [0u8; 32];
        let sys = build_vs(&prog, &input, 1 << 13).expect("build_vs");
        let w_bits = sys_w_bits(&sys);
        let mut ts_p = Transcript::new("magnetar-m3");
        let (vs_proof, _claims) = prove_vs(&sys, &input, &mut ts_p).expect("prove_vs");
        let claims = {
            let mut ts_v = Transcript::new("magnetar-m3");
            verify_vs(sys.a_rom, sys.log_t, &input, &vs_proof, &mut ts_v).expect("verify_vs")
        };
        let t0 = std::time::Instant::now();
        let pcs = prove_pcs(&w_bits, sys.a_rom, sys.log_t, &[], &claims, &[], &mut ts_p)
            .expect("prove_pcs");
        let t_pcs = t0.elapsed();
        let section = pcs_proof_to_bytes(&pcs, sys.log_t, sys.a_rom, &[]);
        let pcs2 = pcs_proof_from_bytes(&section, sys.log_t, sys.a_rom, &[]).expect("codec");
        assert_eq!(pcs2.cm_g, pcs.cm_g);
        let t1 = std::time::Instant::now();
        // Verifier: full replay — VS first, then PCS on the same transcript.
        let mut ts_v = Transcript::new("magnetar-m3");
        let claims2 = verify_vs(sys.a_rom, sys.log_t, &input, &vs_proof, &mut ts_v).expect("vs");
        verify_pcs(sys.a_rom, sys.log_t, &[], &claims2, &[], &pcs2, &mut ts_v)
            .expect("pcs verify");
        let t_verify = t1.elapsed();
        eprintln!(
            "fibonacci VS+PCS: mosaic section={}B, pcs_prove={:?}, full_verify={:?}",
            section.len(),
            t_pcs,
            t_verify
        );
        // Tamper: wrong cm_G root must fail evalarg (root bound by transcript).
        let params = {
            let (_, _, l) = mosaic_layout_for(sys.a_rom, sys.log_t, &[]).unwrap();
            params_for_log_len((l - PACK_VARS) as u32)
        };
        let mut bad = pcs2.clone_cm(&params);
        bad.cm_g[0] ^= 1;
        let mut ts_v2 = Transcript::new("magnetar-m3");
        let claims3 = verify_vs(sys.a_rom, sys.log_t, &input, &vs_proof, &mut ts_v2).unwrap();
        assert!(
            verify_pcs(sys.a_rom, sys.log_t, &[], &claims3, &[], &bad, &mut ts_v2).is_err()
        );
        // Tamper: one mosaic round message flipped.
        let mut bad2 = pcs2.clone_cm(&params);
        if let Some(m) = bad2.batch.round_msgs.first_mut() {
            m[0] = m[0] + K::ONE;
        }
        let mut ts_v3 = Transcript::new("magnetar-m3");
        let claims4 = verify_vs(sys.a_rom, sys.log_t, &input, &vs_proof, &mut ts_v3).unwrap();
        assert!(
            verify_pcs(sys.a_rom, sys.log_t, &[], &claims4, &[], &bad2, &mut ts_v3).is_err()
        );
    }

    impl PcsProof {
        fn clone_cm(&self, params: &LigeritoParams) -> PcsProof {
            PcsProof {
                cm_g: self.cm_g,
                batch: BatchOutput {
                    r_G: self.batch.r_G.clone(),
                    v_G: self.batch.v_G,
                    round_msgs: self.batch.round_msgs.clone(),
                },
                rs: RingSwitchProof::from_bytes(&self.rs.to_bytes()).unwrap(),
                lig: LigeritoProof::from_bytes(&self.lig.to_bytes(params), params).unwrap(),
            }
        }
    }
}

/// Standalone opening of MLE claims on a committed BIT table (packing
/// basis: 128 bits per K element, LSB-first — same as G). Used for the
/// preprocess commitments (cm_ROM bit table): the claims batch through a
/// single-component mosaic, ring-switch, and ONE Ligerito argument against
/// the given commitment.
pub struct BitTableOpening {
    pub batch: BatchOutput,
    pub rs: RingSwitchProof,
    pub lig: LigeritoProof,
}

pub fn open_bit_table_claims(
    bits: &[u8],
    claims: &[(Vec<F256>, F256)], // (point over the BIT cube, value)
    params_log_len: u32,
    ts: &mut Transcript,
) -> Result<(BitTableOpening, [u8; 32]), String> {
    let log_len = bits.len().trailing_zeros() as usize;
    if bits.len() != 1usize << log_len {
        return Err("bit table not a power-of-two length".into());
    }
    if log_len < PACK_VARS + 1 {
        return Err("bit table too small for the ring switch".into());
    }
    let layout = MosaicLayout::with_log_len(&[log_len], log_len)
        .map_err(|e| format!("bit-table layout: {e}"))?;
    let mclaims: Vec<(usize, Vec<K>, K)> = claims
        .iter()
        .map(|(p, v)| claim_to_k(0, p, *v))
        .collect::<Result<_, _>>()?;
    let packed = mpcs::ringswitch::pack_bits(bits);
    let (cm, matrix) = mpcs::commit::commit(
        &packed,
        &params_for_log_len((log_len - PACK_VARS) as u32),
    );
    ts.absorb_bytes(dom::PCS, &cm);
    for (p, v) in claims {
        for &r in p.iter() {
            ts.absorb_field256(dom::MOSAIC, r);
        }
        ts.absorb_field256(dom::MOSAIC, *v);
    }
    let batch = mosaic_prove_batch(ts, &layout, bits, &mclaims);
    let (rs, rho) = prove_ringswitch_with_rho(ts, bits, &batch.r_G, batch.v_G);
    let mut prover = LigeritoProver::with_matrix(
        params_for_log_len((log_len - PACK_VARS) as u32),
        packed,
        matrix,
    );
    let lig = prover.open(ts, &rho, rs.final_value);
    Ok((
        BitTableOpening { batch, rs, lig },
        cm,
    ))
}

pub fn verify_bit_table_claims(
    claims: &[(Vec<F256>, F256)],
    cm: &[u8; 32],
    opening: &BitTableOpening,
    params_log_len: u32,
    ts: &mut Transcript,
) -> Result<(), String> {
    let n = claims.len();
    if n == 0 {
        return Err("no claims".into());
    }
    let log_len = claims[0].0.len();
    let layout = MosaicLayout::with_log_len(&[log_len], log_len)
        .map_err(|e| format!("bit-table layout: {e}"))?;
    let mclaims: Vec<(usize, Vec<K>, K)> = claims
        .iter()
        .map(|(p, v)| claim_to_k(0, p, *v))
        .collect::<Result<_, _>>()?;
    ts.absorb_bytes(dom::PCS, cm);
    for (p, v) in claims {
        for &r in p.iter() {
            ts.absorb_field256(dom::MOSAIC, r);
        }
        ts.absorb_field256(dom::MOSAIC, *v);
    }
    mosaic_verify_batch(ts, &layout, &mclaims, &opening.batch.round_msgs, opening.batch.v_G)
        .map_err(|e| format!("bit-table batch: {e}"))?;
    let (rho, vstar) = check_ringswitch(ts, &opening.batch.r_G, opening.batch.v_G, &opening.rs)
        .map_err(|e| format!("bit-table ring switch: {e}"))?;
    let ok = lig_verify(
        &params_for_log_len(params_log_len),
        cm,
        &rho,
        vstar,
        &opening.lig,
        ts,
    );
    if ok {
        Ok(())
    } else {
        Err("bit-table Ligerito argument rejected".into())
    }
}

#[cfg(test)]
mod bit_table_tests {
    use super::*;

    #[test]
    fn bit_table_opening_roundtrip_and_tamper() {
        let mut s = 0x5EEDu64;
        let mut nx = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let log_len = 14usize;
        let bits: Vec<u8> = (0..(1usize << log_len)).map(|_| (nx() & 1) as u8).collect();
        let claims: Vec<(Vec<F256>, F256)> = (0..3)
            .map(|_| {
                let pt: Vec<K> = (0..log_len).map(|_| K(nx() as u128)).collect();
                let tab: Vec<K> = bits.iter().map(|&b| K(b as u128)).collect();
                let v = mpoly::mle_eval(&tab, &pt);
                (
                    pt.iter().map(|&x| F256::from_k(x)).collect(),
                    F256::from_k(v),
                )
            })
            .collect();
        let mut ts = Transcript::new("btt");
        let (op, cm) = open_bit_table_claims(&bits, &claims, (log_len - PACK_VARS) as u32, &mut ts)
            .unwrap();
        let mut tv = Transcript::new("btt");
        verify_bit_table_claims(&claims, &cm, &op, (log_len - PACK_VARS) as u32, &mut tv).unwrap();
        // tampered claim value rejected
        let mut bad = claims.clone();
        bad[0].1 = bad[0].1 + F256::ONE;
        let mut tv2 = Transcript::new("btt");
        assert!(verify_bit_table_claims(&bad, &cm, &op, (log_len - PACK_VARS) as u32, &mut tv2).is_err());
        // wrong cm rejected
        let mut cm2 = cm;
        cm2[0] ^= 1;
        let mut tv3 = Transcript::new("btt");
        assert!(verify_bit_table_claims(&claims, &cm2, &op, (log_len - PACK_VARS) as u32, &mut tv3).is_err());
    }
}

pub fn bit_table_opening_to_bytes(p: &BitTableOpening, params_log_len: u32) -> Vec<u8> {
    let params = params_for_log_len(params_log_len);
    let mut b = Vec::new();
    put_fields(&mut b, &p.batch.r_G);
    put_field(&mut b, p.batch.v_G);
    put_u32(&mut b, p.batch.round_msgs.len() as u32);
    for m in &p.batch.round_msgs {
        put_fields(&mut b, m);
    }
    let rs = p.rs.to_bytes();
    put_u32(&mut b, rs.len() as u32);
    b.extend_from_slice(&rs);
    let lig = p.lig.to_bytes(&params);
    put_u32(&mut b, lig.len() as u32);
    b.extend_from_slice(&lig);
    b
}

pub fn bit_table_opening_from_bytes(
    bytes: &[u8],
    params_log_len: u32,
    log_len: usize,
) -> Result<BitTableOpening, String> {
    let params = params_for_log_len(params_log_len);
    let mut sr = SectionReader::new(bytes);
    let r_g = sr.fields(log_len).map_err(|e| e.to_string())?;
    let v_g = sr.field().map_err(|e| e.to_string())?;
    let n = sr.u32().map_err(|e| e.to_string())? as usize;
    let mut round_msgs: Vec<[K; 3]> = Vec::with_capacity(n);
    for _ in 0..n {
        round_msgs.push(
            sr.fields(3)
                .map_err(|e| e.to_string())?
                .try_into()
                .unwrap(),
        );
    }
    let rs_len = sr.u32().map_err(|e| e.to_string())? as usize;
    let rs_b = sr.take(rs_len).map_err(|e| e.to_string())?;
    let rs = RingSwitchProof::from_bytes(rs_b).ok_or("rs decode")?;
    let lig_len = sr.u32().map_err(|e| e.to_string())? as usize;
    let lig_b = sr.take(lig_len).map_err(|e| e.to_string())?;
    let lig = LigeritoProof::from_bytes(lig_b, &params).ok_or("lig decode")?;
    if !sr.done() {
        return Err("trailing bytes in bit-table opening".into());
    }
    Ok(BitTableOpening {
        batch: BatchOutput { r_G: r_g, v_G: v_g, round_msgs },
        rs,
        lig,
    })
}

/// Wire length of a pcs proof at the head of a buffer (for splitting the
/// concatenated [pcs][rom-opening] mosaic section). Parses the prefix
/// structurally: r_G(l) + v_G + round count + rounds + rs + lig lengths.
#[cfg(test)]
fn protocol3_vs_logt(_vs: &[mpoly::VirtualClaim]) -> usize {
    // caller's log_t; reconstructed from the claim point lengths is not
    // possible here — return via a thread-local set by prove_pcs.
    VS_LOGT.with(|c| c.get())
}

#[cfg(test)]
thread_local! {
    static VS_LOGT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub fn pcs_wire_len(
    bytes: &[u8],
    n_rounds: usize,
    _rom_table_log: usize,
) -> Result<usize, String> {
    let mut sr = SectionReader::new(bytes);
    sr.take(32).map_err(|e| e.to_string())?; // cm_g
    sr.fields(n_rounds).map_err(|e| e.to_string())?;
    sr.field().map_err(|e| e.to_string())?;
    let n_r = sr.u32().map_err(|e| e.to_string())? as usize;
    for _ in 0..n_r {
        sr.fields(3).map_err(|e| e.to_string())?;
    }
    let rs_len = sr.u32().map_err(|e| e.to_string())? as usize;
    sr.take(rs_len).map_err(|e| e.to_string())?;
    let lig_len = sr.u32().map_err(|e| e.to_string())? as usize;
    sr.take(lig_len).map_err(|e| e.to_string())?;
    Ok(sr.pos)
}
