//! Honest source-reduction/PCS diagnostic on actual native guest records.
//! Permission uses the existing RAM0 static slot ONLY in this diagnostic;
//! production C3 needs the proposed fourth trusted oracle. No ISA certificate.
use marith::layout::Layout;
use mfield::{tower256::F256 as F, K};
use mhash::{dom, Transcript};
use mprove::{
    pcs::{self, total, ExtraTab},
    ram_permission as rp,
};
use std::time::Instant;
fn main() -> Result<(), String> {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "guests/fibonacci.elf".into());
    let prog = mvm::elf::load(&std::fs::read(&path).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let start = Instant::now();
    let dual = mprove::protocol3::build_dual(&prog, [0; 32], 4096, 32)?;
    let (words, row_words, rows, width) = dual.w_bits.into_parts();
    let witness = mspartan::WitnessBits::from_packed(words, row_words, rows, width);
    let n = dual.log_t;
    let a = dual.layout.a_rom;
    let layout = Layout::new(a, 32, n);
    let table = rp::PermissionTable::from_program(&prog)?;
    let ell = table.log_rows;
    let indices = table.indices(&layout, |j, c| witness.bit_padded(j, c))?;
    let index = rp::index_bit_table(&indices, ell)?;
    let extra = vec![(rp::AUX_PERMISSION_INDEX, ExtraTab::Bytes(index))];
    let extra_lens = vec![(rp::AUX_PERMISSION_INDEX, n as usize + 5)];
    let prepared = pcs::prepare_pcs(&witness, a, n, extra)?;
    let cm_g = prepared.cm_g;
    let pre = mprove::preprocess::preprocess(&prog)?;
    let rom = mprove::preprocess::build_rom(&prog)?;
    let rom_bits = mprove::memstages::rom_bit_table(&rom);
    let rom_log = rom_bits.len().trailing_zeros() - 7;
    let rom_claims = vec![(
        vec![F::ZERO; rom_log as usize + 7],
        F::from_k(K(rom_bits[0] as u128)),
    )];
    let bits = table.bit_table();
    let packed = table.packed_table();
    let root = mpcs::commit::commit(
        &packed,
        &mpcs::params::params_for_log_len_lagrange(ell as u32),
    )
    .0;
    let prefix = |tr: &mut Transcript| {
        tr.absorb_bytes(
            dom::PROOF_INIT,
            b"Magnetar/permission-PCS-diagnostic/not-C3/v1",
        );
        tr.absorb_bytes(dom::PROOF_INIT, &pre.vk.to_bytes());
        tr.absorb_bytes(dom::PROOF_INIT, &root);
        tr.absorb_bytes(dom::PROOF_INIT, &cm_g);
        tr.absorb_bytes(dom::PROOF_INIT, &[0; 32]);
        for v in [a, n, ell as u32, 4096, rp::AUX_PERMISSION_INDEX] {
            tr.absorb_u32(dom::PROOF_INIT, v);
        }
    };
    let mut tp = Transcript::new("permission-PCS-diagnostic-d");
    prefix(&mut tp);
    let reduce_start = Instant::now();
    let (p, claims) = rp::prove(&mut tp, &layout, &table, &indices, |j, c| {
        witness.bit_padded(j, c)
    })?;
    let reduction_seconds = reduce_start.elapsed().as_secs_f64();
    let section = rp::to_bytes(&p);
    let stage: Vec<_> = claims
        .trace
        .iter()
        .map(|c| (c.code, c.point.clone(), c.value))
        .collect();
    let pcs_start = Instant::now();
    let proof = total::open(
        prepared,
        &[],
        &stage,
        total::ProgramTable {
            bits: &rom_bits,
            claims: &rom_claims,
            params_log_len: rom_log,
            root: pre.vk.cm_rom,
        },
        total::ProgramTable {
            bits: &bits,
            claims: &claims.table,
            params_log_len: ell as u32,
            root,
        },
        &mut tp,
    )?;
    let pcs_seconds = pcs_start.elapsed().as_secs_f64();
    let pcs_bytes = total::to_bytes(&proof, a, n, &extra_lens, rom_log, ell as u32)?;
    let proof = total::from_bytes(&pcs_bytes, a, n, &extra_lens, rom_log, ell as u32)?;
    let mut tv = Transcript::new("permission-PCS-diagnostic-d");
    prefix(&mut tv);
    let verify_start = Instant::now();
    let decoded = rp::from_bytes(&section, n as usize, ell)?;
    let expected = rp::verify(&mut tv, &layout, ell, &decoded)?;
    let stages: Vec<_> = expected
        .trace
        .iter()
        .map(|c| (c.code, c.point.clone(), c.value))
        .collect();
    // The verifier APIs receive only roots, public geometry and residuals.
    // No table bytes or Program are passed to either verifier.
    total::verify(
        a,
        n,
        &extra_lens,
        &[],
        &stages,
        total::ProgramClaims {
            claims: &rom_claims,
            params_log_len: rom_log,
            root: pre.vk.cm_rom,
        },
        total::ProgramClaims {
            claims: &expected.table,
            params_log_len: ell as u32,
            root,
        },
        &proof,
        &mut tv,
    )?;
    let verify_seconds = verify_start.elapsed().as_secs_f64();
    let mut bad_root = root;
    bad_root[0] ^= 1;
    let mut tv = Transcript::new("permission-PCS-diagnostic-d");
    prefix(&mut tv);
    let expected = rp::verify(&mut tv, &layout, ell, &decoded)?;
    assert!(total::verify(
        a,
        n,
        &extra_lens,
        &[],
        &stages,
        total::ProgramClaims {
            claims: &rom_claims,
            params_log_len: rom_log,
            root: pre.vk.cm_rom
        },
        total::ProgramClaims {
            claims: &expected.table,
            params_log_len: ell as u32,
            root: bad_root
        },
        &proof,
        &mut tv
    )
    .is_err());
    let levels = total::check_query_budget(a, n, &extra_lens, rom_log, ell as u32)?;
    println!("{{\"kind\":\"permission_pcs_diagnostic\",\"program\":{path:?},\"log_t\":{n},\"table_row_log\":{ell},\"blocks\":{},\"source_claims\":{},\"static_claims\":{},\"permission_bytes\":{},\"joint_pcs_bytes\":{},\"total_diagnostic_bytes\":{},\"reduction_seconds\":{reduction_seconds},\"pcs_seconds\":{pcs_seconds},\"verify_seconds\":{verify_seconds},\"total_seconds\":{},\"conditional_partial_levels\":{levels},\"queries\":{},\"rate\":0.125,\"trusted_permission_root_changed_rejected\":true,\"one_joint_evaluation\":true,\"production_C3\":false}}",
        table.blocks.len(),claims.trace.len(),claims.table.len(),section.len(),pcs_bytes.len(),section.len()+pcs_bytes.len(),start.elapsed().as_secs_f64(),mpcs::params::QUERIES);
    println!("RAM_PERMISSION_PCS_PASS");
    Ok(())
}
