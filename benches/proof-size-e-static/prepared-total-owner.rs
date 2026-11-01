// Proposed addition to crates/mprove/src/pcs/total.rs, for its owner to review.
// This file is patch input, not an activated Rust module. Existing private
// reduction helpers stay inside their owning module. No PCS engine is copied.

pub struct StaticPcsProof {
    pub disclosures: Vec<u8>,
    pub witness: WitnessReduction,
    pub partial: [Option<BitTableReduction>; 2],
    pub evaluation: TotalProof,
}

pub fn open_static(
    prepared: PreparedPcs,
    vs_claims: &[mpoly::VirtualClaim],
    stage_claims: &[(u32, Vec<F256>, F256)],
    static_bits: [&[u8]; 2],
    disclosures: Vec<u8>,
    done: &crate::static_opening::consumer::DischargedStatics<'_>,
    tr: &mut Transcript,
) -> Result<StaticPcsProof, String> {
    let (witness, wi) = reduce_prepared_pcs(prepared, vs_claims, stage_claims, tr)?;
    let mut reductions = [None, None];
    let mut partial = [None, None];
    for i in 0..2 {
        let label = i as u32 + 1;
        if let Some(c) = done.partial_claims(label)? {
            let (r, input) = reduce_program_table(
                label,
                ProgramTable {
                    bits: static_bits[i],
                    claims: c.claims,
                    params_log_len: c.params_log_len,
                    root: c.root,
                },
                tr,
            )?;
            reductions[i] = Some(r);
            partial[i] = Some(input);
        }
    }
    let inputs = done.join_inputs(wi, partial)?;
    let evaluation = joint::open(inputs, tr)?;
    Ok(StaticPcsProof {
        disclosures,
        witness,
        partial: reductions,
        evaluation,
    })
}

pub fn verify_static(
    a_rom: u32,
    log_t: u32,
    extra: &[(u32, usize)],
    vs_claims: &[mpoly::VirtualClaim],
    stage_claims: &[(u32, Vec<F256>, F256)],
    done: &crate::static_opening::consumer::DischargedStatics<'_>,
    proof: &StaticPcsProof,
    tr: &mut Transcript,
) -> Result<(), String> {
    let w = verify_witness_reduction(
        a_rom,
        log_t,
        extra,
        vs_claims,
        stage_claims,
        &proof.witness.cm_g,
        &proof.witness.batch,
        &proof.witness.rs,
        tr,
    )?;
    let mut partial = [None, None];
    for i in 0..2 {
        let label = i as u32 + 1;
        match (done.partial_claims(label)?, &proof.partial[i]) {
            (None, None) => (),
            (Some(c), Some(r)) => partial[i] = Some(verify_program_table(label, c, r, tr)?),
            _ => return Err("static PCS: omitted/extra partial reduction".into()),
        }
    }
    let statements = done.join_statements(w, partial)?;
    if !joint::verify(&statements, &proof.evaluation, tr) {
        return Err("static PCS: one joint evaluation rejected".into());
    }
    Ok(())
}

const STATIC_SECTION_VERSION: &[u8; 8] = b"MPC3S001";

/// Every disclosure byte is included once. All sizes are derived from the plan.
/// C3 prepares these disclosures against the key BEFORE any challenge; the
/// serializer is not another codeword verifier. This version uses native joint
/// encoding; composing the dictionary codec needs another owner version marker.
pub fn static_to_bytes(
    proof: &StaticPcsProof,
    plan: &crate::static_opening::consumer::StaticPlan,
) -> Result<Vec<u8>, String> {
    if proof.disclosures.len() != plan.disclosure_len()? {
        return Err("static PCS: disclosure length".into());
    }
    let shapes = plan.shapes(proof.witness.cm_g);
    let mut b = proof.witness.cm_g.to_vec();
    b.extend_from_slice(STATIC_SECTION_VERSION);
    b.extend_from_slice(&proof.disclosures);
    write_reduction(
        &mut b,
        &proof.witness.batch,
        &proof.witness.rs,
        shapes[0].point.len() + PACK_VARS,
    )?;
    for i in 0..2 {
        let label = i as u32 + 1;
        match (plan.is_direct(label)?, &proof.partial[i]) {
            (true, None) => (),
            (false, Some(r)) => {
                let shape = shapes
                    .iter()
                    .find(|s| s.label == label)
                    .ok_or("static PCS: shape")?;
                write_reduction(&mut b, &r.batch, &r.rs, shape.point.len() + PACK_VARS)?;
            }
            _ => return Err("static PCS: partial codec coverage".into()),
        }
    }
    b.extend_from_slice(
        &proof
            .evaluation
            .to_bytes(&shapes)
            .ok_or("static PCS: joint encode")?,
    );
    Ok(b)
}

pub fn static_from_bytes(
    bytes: &[u8],
    plan: &crate::static_opening::consumer::StaticPlan,
) -> Result<StaticPcsProof, String> {
    let mut sr = SectionReader::new(bytes);
    let cm_g = sr.take(32).map_err(|e| e.to_string())?.try_into().unwrap();
    if sr.take(8).map_err(|e| e.to_string())? != STATIC_SECTION_VERSION {
        return Err("static PCS: section version".into());
    }
    let disclosures = sr
        .take(plan.disclosure_len()?)
        .map_err(|e| e.to_string())?
        .to_vec();
    let shapes = plan.shapes(cm_g);
    let w = read_reduction(&mut sr, shapes[0].point.len() + PACK_VARS)?;
    let mut partial = [None, None];
    for i in 0..2 {
        let label = i as u32 + 1;
        if !plan.is_direct(label)? {
            let shape = shapes
                .iter()
                .find(|s| s.label == label)
                .ok_or("static PCS: shape")?;
            partial[i] = Some(read_reduction(&mut sr, shape.point.len() + PACK_VARS)?);
        }
    }
    let evaluation =
        TotalProof::from_bytes(&sr.buf[sr.pos..], &shapes).ok_or("static PCS: joint decode")?;
    Ok(StaticPcsProof {
        disclosures,
        witness: WitnessReduction {
            cm_g,
            batch: w.batch,
            rs: w.rs,
        },
        partial,
        evaluation,
    })
}
