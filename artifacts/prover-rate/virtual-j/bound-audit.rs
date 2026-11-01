//! Read an accepted native proof as data and audit the added consumer regime.
//! No program/trace is an input; no full-system security verdict is asserted.
use marith::layout::{Layout, SegId};
use mfield::K;
use mhash::{dom, Transcript};
use mprove::{c3, pcs, protocol3, wire};

fn u32_at(bytes: &[u8], offset: usize) -> usize {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize
}
fn value_count(bytes: &[u8], a: usize, d: usize, n: usize) -> usize {
    let count = u32_at(bytes, 0);
    assert_eq!(
        bytes.len(),
        4 + count * (3 * a + 2 * n * (d + 3) + 2 * d + 4) * 32
    );
    count
}
fn consumer_tail(bytes: &[u8]) -> &[u8] {
    let old = u32_at(bytes, 0);
    &bytes[4 + old..]
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    assert_eq!(argv.len(), 4, "audit VK PUBLIC PROOF");
    let vk = wire::Vk::from_bytes(&std::fs::read(&argv[1]).unwrap()).unwrap();
    let public = wire::PublicJson::from_json(&std::fs::read_to_string(&argv[2]).unwrap()).unwrap();
    let input = mprove::audit::decode_hex64(&public.input_hex).unwrap();
    let output = mprove::audit::decode_hex(&public.output_hex).unwrap();
    let bytes = std::fs::read(&argv[3]).unwrap();
    c3::verify_c3(&vk, &input, &output, &bytes).unwrap();
    let proof = c3::c3_from_bytes(&bytes).unwrap();
    let n = proof.log2_t as usize;
    let log_output = output.len().max(1).next_power_of_two().trailing_zeros();
    let extra = c3::stage_extra_lens(proof.log2_t, log_output, vk.log_rows_rom);
    let (ml, codes, _) = pcs::mosaic_layout_for_policy(
        vk.log_rows_rom,
        proof.log2_t,
        &extra,
        pcs::WitnessCommitments::VirtualAll,
    )
    .unwrap();
    let virtual_ids = [
        SegId::Pc,
        SegId::Fetch,
        SegId::Rs1v,
        SegId::Rs2v,
        SegId::Rdv,
        SegId::RamR,
        SegId::RamWa,
        SegId::RamWv,
        SegId::ShiftOut,
        SegId::StateIn,
        SegId::StateOut,
    ];
    assert!(virtual_ids.iter().all(|id| !codes.contains(&id.code())));
    let mut ts = Transcript::new(c3::C3_TRANSCRIPT);
    let cm: [u8; 32] = proof.mosaic_section[..32].try_into().unwrap();
    c3::bind_c3_statement(
        &mut ts,
        &vk,
        &input,
        &output,
        proof.log2_t,
        proof.retired,
        proof.requested_cycles,
        &cm,
    )
    .unwrap();
    let vs = protocol3::vs_proof_from_bytes(&proof.vs_section).unwrap();
    let claims = protocol3::verify_vs(vk.log_rows_rom, proof.log2_t, &input, &vs, &mut ts).unwrap();
    let virtual_claims: Vec<_> = claims
        .iter()
        .filter(|c| match c.poly {
            mpoly::PolyId::Segment(code) => virtual_ids.iter().any(|id| id.code() == code),
            _ => false,
        })
        .collect();
    assert_eq!(virtual_claims.len(), 11);
    assert!(virtual_claims
        .iter()
        .all(|c| c.point.iter().any(|r| r.hi != K::ZERO)));
    for c in &virtual_claims {
        assert_eq!(&c.point[..n], &virtual_claims[0].point[..n]);
    }
    let (dual, _, _) = protocol3::build_dual_relation(vk.log_rows_rom, proof.log2_t).unwrap();
    assert!([&dual.bin.base.a, &dual.bin.base.b, &dual.bin.base.c]
        .iter()
        .flat_map(|m| &m.entries)
        .all(|e| e.2 == K::ZERO || e.2 == K::ONE));
    assert_eq!(dual.bin.log_q, dual.fld.log_q);
    assert_eq!(dual.bin.base.w_vars, dual.fld.base.w_vars);
    let mut regs = wire::SectionReader::new(&proof.regs_section);
    regs.byte_blob().unwrap();
    let r = value_count(
        regs.byte_blob().unwrap(),
        mprove::memwire::REGS_A,
        mprove::memwire::REGS_D,
        n,
    );
    assert!(regs.byte_blob().unwrap().is_empty());
    assert!(regs.done());
    let mut ram = wire::SectionReader::new(&proof.ram_section);
    ram.byte_blob().unwrap();
    let m = value_count(
        ram.byte_blob().unwrap(),
        mprove::memwire::RAM_A,
        mprove::memwire::RAM_D,
        n,
    );
    let address = ram.byte_blob().unwrap();
    assert!(ram.done());
    let w = mprove::memwire::RAM_A / mprove::memwire::RAM_D;
    assert_eq!(u32_at(address, 0), w + n);
    let layout = Layout::new(vk.log_rows_rom, 30, proof.log2_t);
    let columns = layout.alloc_width(SegId::StateIn).trailing_zeros() as usize;
    let state = consumer_tail(&proof.state_section);
    assert_eq!(u32_at(state, 0), columns + n);
    assert_eq!(u32_at(state, 4 + (columns + n) * 3 * 32), 1);
    let shift = consumer_tail(&proof.shift_section);
    assert_eq!(u32_at(shift, 0), 14 + n);
    let bytecode = consumer_tail(&proof.shout_section);
    assert_eq!(u32_at(bytecode, 0), vk.log_rows_rom as usize + n);
    let coefficient = (1 + 2 * (vk.log_rows_rom as usize + n))
        + (29 + 4 * n)
        + (1 + 2 * (columns + n))
        + r * (2 * mprove::memwire::REGS_A + 2 * (mprove::memwire::REGS_D + 2) * n)
        + m * (2 * mprove::memwire::RAM_A + 2 * (mprove::memwire::RAM_D + 2) * n)
        + (1 + 2 * w + 3 * n);
    println!("VIRTUAL_BOUND accepted_native_proof=true original_VS_virtual_claims=11 original_VS_points_have_high_limbs=true shared_instance_point=true virtual_codes_in_G=0 components={} log_G={} binary_matrix_coefficients=true",codes.len(),ml.l());
    println!("VIRTUAL_BOUND field_bits=256 log_t={n} a_rom={} register_value_claims={r} RAM_value_claims={m} state_column_vars={columns} added_public_coin_error_coefficient={coefficient} denominator=2^256",vk.log_rows_rom);
    println!("VIRTUAL_BOUND excludes_legacy_reductions_PCS_FS_and_unproved_premises=true full_system_security_unestablished=true");
    // Keep the shared transcript live in this check; it is not a typed oracle.
    let _ = ts.challenge_field256(dom::VS_INNER);
}
