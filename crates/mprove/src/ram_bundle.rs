//! Full32 RAM reduction bundle. All scalar residuals remain obligations:
//! trace claims are opened against early cm_G; initial claims against the
//! trusted sparse cm_RAM0 from the key. The verifier never receives a program.
use crate::wire::{put_bytes, put_u32, SectionReader};
use crate::{memwire256 as mw, ram_address, ram_initial};
use marith::layout::Layout;
use mfield::tower256::F256;
use mhash::Transcript;
use mmem::twist::TwistTrace;

pub type InitialClaims = Vec<(Vec<F256>, F256)>;
fn initial_point(proof: &mw::TwistStageProof, k: usize) -> &[F256] {
    let rho = if k == 0 {
        &proof.i2[0].rho
    } else {
        &proof.i3.rho
    };
    &rho[..mw::RAM_A]
}
fn shape(params: &mw::TwistStageParams, layout: &Layout) -> Result<(), String> {
    if params.a != 32
        || params.d != 4
        || params.p != 1
        || params.regs
        || !params.sparse_initial
        || params.log_words != 0
        || params.n != layout.log_t as usize
        || layout.a_ram != 32
    {
        return Err("full32 RAM bundle geometry".into());
    }
    Ok(())
}
pub fn prove(
    tr: &mut Transcript,
    trace: &TwistTrace,
    params: &mw::TwistStageParams,
    image: &ram_initial::InitialImage,
    layout: &Layout,
    bit: impl Fn(usize, usize) -> u8,
    prior_codes: Vec<u32>,
) -> Result<(mw::TwistStageOut, InitialClaims, Vec<u8>), String> {
    shape(params, layout)?;
    let mut stage = mw::twist_stage_prove_initial(tr, trace, params, &image.entries, prior_codes);
    let mut blocks = vec![mw::twist_stage_to_bytes(&stage.proof)];
    for write in [false, true] {
        let (proof, claims) = ram_address::prove(
            tr,
            layout,
            &stage.port_requests[write as usize],
            write,
            &bit,
        )?;
        blocks.push(ram_address::to_bytes(&proof));
        stage.claims.extend(claims);
    }
    let mut initial = Vec::new();
    for k in 0..2 {
        let (proof, claims) = ram_initial::prove(
            tr,
            image,
            &stage.proof.q,
            initial_point(&stage.proof, k),
            stage.proof.ram0_iota[k],
        )?;
        blocks.push(ram_initial::to_bytes(&proof));
        initial.extend(claims.into_iter().map(|c| (c.point, c.value)));
    }
    let mut bytes = Vec::new();
    put_u32(&mut bytes, 1);
    for block in blocks {
        put_bytes(&mut bytes, &block);
    }
    Ok((stage, initial, bytes))
}
pub fn verify(
    tr: &mut Transcript,
    params: &mw::TwistStageParams,
    log_rows: usize,
    layout: &Layout,
    prior_codes: &[u32],
    bytes: &[u8],
) -> Result<(Vec<mw::StageClaim>, InitialClaims, mw::TwistStageProof), String> {
    shape(params, layout)?;
    let mut sr = SectionReader::new(bytes);
    if sr.u32().map_err(|e| e.to_string())? != 1 {
        return Err("RAM bundle version".into());
    }
    let proof = mw::twist_stage_from_bytes(sr.byte_blob().map_err(|e| e.to_string())?)?;
    let (mut claims, requests) =
        mw::twist_stage_verify_with_ports(tr, params, prior_codes, &proof)?;
    for write in [false, true] {
        let p =
            ram_address::from_bytes(sr.byte_blob().map_err(|e| e.to_string())?, params.n, write)?;
        claims.extend(ram_address::verify(
            tr,
            layout,
            &requests[write as usize],
            write,
            &p,
        )?);
    }
    let mut initial = Vec::new();
    for k in 0..2 {
        let p = ram_initial::from_bytes(sr.byte_blob().map_err(|e| e.to_string())?, log_rows)?;
        initial.extend(
            ram_initial::verify(
                tr,
                log_rows,
                &proof.q,
                initial_point(&proof, k),
                proof.ram0_iota[k],
                &p,
            )?
            .into_iter()
            .map(|c| (c.point, c.value)),
        );
    }
    if !sr.done() {
        return Err("RAM bundle trailing bytes".into());
    }
    Ok((claims, initial, proof))
}
