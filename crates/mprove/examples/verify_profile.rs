//! verify-profile (core lead scratch): time each stage of verify_c3 to
//! find the per-T verify term. Not part of the product surface.
use std::time::Instant;

use mhash::dom;
use mhash::transcript::Transcript;

fn x_row(input32: &[u8; 32], x_vars: usize) -> Vec<mfield::K> {
    let mut x = vec![mfield::K::ZERO; x_vars];
    let bits = marith::layout::Layout::public_input_poly(input32);
    for (j, &b) in bits.iter().enumerate().take(x_vars.min(256)) {
        x[j] = mfield::K((b & 1) as u128);
    }
    x
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args
        .get(1)
        .map(|s| s.as_str())
        .unwrap_or("guests/fibonacci.elf");
    let budget: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1 << 13);
    let bytes = std::fs::read(path).expect("elf");
    let mut input = [0u8; 32];
    if let Some(seed) = args.get(3).and_then(|s| s.parse::<u64>().ok()) {
        input[..8].copy_from_slice(&seed.to_le_bytes());
    }
    let prog = mvm::elf::load(&bytes).unwrap();
    let p = mprove::c3::prove_c3(&prog, &input, budget).expect("prove_c3");
    let vk = mprove::preprocess::preprocess(&prog).unwrap().vk;
    let log_t = p.log2_t;
    let a_rom = vk.log_rows_rom;
    eprintln!(
        "guest={} log2_t={} retired={} proof_bytes={}",
        path,
        log_t,
        p.retired,
        mprove::c3::c3_to_bytes(&p).len()
    );

    // ---- replicate verify_c3 stage by stage, timed (mirrors c3.rs) ----
    let wire = mprove::c3::c3_to_bytes(&p);
    let mut ts = Transcript::new(mprove::c3::C3_TRANSCRIPT);
    let vs_proof = mprove::protocol3::vs_proof_from_bytes(&p.vs_section).unwrap();

    let t0 = Instant::now();
    let (dual, seg, w_vars) = mprove::protocol3::build_dual_relation(a_rom, log_t).unwrap();
    let t_dual = t0.elapsed();

    let t0 = Instant::now();
    let x = x_row(&input, w_vars as usize - 1);
    let t_x = t0.elapsed();

    let t0 = Instant::now();
    ts.absorb_u32(dom::VSO, a_rom);
    ts.absorb_u32(dom::VSO, log_t);
    ts.absorb_bytes(dom::VSO, &input);
    let t_abs = t0.elapsed();

    let t0 = Instant::now();
    let claims = mspartan::virtual_spartan_verify(&dual, &seg, &mut ts, &x, &vs_proof).unwrap();
    let t_vs = t0.elapsed();
    eprintln!(
        "verify_vs_ms={} [dual_build={} x_row={} absorb={} vs_check={}]",
        (t_dual + t_x + t_abs + t_vs).as_millis(),
        t_dual.as_millis(),
        t_x.as_millis(),
        t_abs.as_millis(),
        t_vs.as_millis()
    );
    ts.absorb_bytes(dom::VSO, &p.output);

    // TwistTape.
    let t0 = Instant::now();
    let l2 = p.output.len().max(1).next_power_of_two();
    let log_l2 = l2.trailing_zeros();
    let layout = marith::layout::Layout::new(a_rom, 30, log_t);
    let spec_of = |id: marith::layout::SegId| {
        layout
            .segs
            .iter()
            .find(|s| s.id == id)
            .ok_or_else(|| format!("layout without {id:?}"))
            .cloned()
            .unwrap()
    };
    // [repr stage 2] the tape stage retired; the OWT replaces it.
    let owt_proof = mprove::memstages_stages::owt_from_bytes(&p.owt_section).unwrap();
    let shadow_cols = mprove::memstages_stages::ShadowCols {
        alu_log: 8,
        lamw: marith::visa::emit_bits::LAMW,
        sw: marith::visa::emit_bits::SW,
        pw: marith::visa::emit_bits::PW,
        ow: marith::visa::emit_bits::OW,
        alu_code: marith::layout::SegId::Emit.code(),
    };
    let _owt_claims = mprove::memstages_stages::owt_stage_verify(
        &mut ts,
        &p.output,
        p.log2_t,
        &shadow_cols,
        &owt_proof,
    )
    .unwrap();

    let t_tape = t0.elapsed();

    // Shout.
    let t0 = Instant::now();
    let pc_spec = spec_of(marith::layout::SegId::Pc);
    let fetch_spec = spec_of(marith::layout::SegId::Fetch);
    let width = mvm::rom::RomRow::width_bits(a_rom) as u32;
    let shout_st = mprove::memstages::ShoutStage::new(log_t, a_rom, width);
    let shout_proof = mprove::memstages::shout_stage_from_bytes(&p.shout_section).unwrap();
    let (shout_claims, rom_claims) = mprove::memstages::verify_shout(
        &shout_st,
        pc_spec.alloc.trailing_zeros() as usize,
        fetch_spec.alloc.trailing_zeros() as usize,
        marith::layout::SegId::Pc.code(),
        marith::layout::SegId::Fetch.code(),
        0,
        &shout_proof,
        &mut ts,
    )
    .unwrap();
    let t_shout = t0.elapsed();
    eprintln!(
        "stages_ms: tape={} shout={}",
        t_tape.as_millis(),
        t_shout.as_millis()
    );

    // PCS.
    let t0 = Instant::now();
    let mut extra: Vec<(u32, usize)> = Vec::new();
    // [repr stage 3] the d_f OHF comps (mirror of c3::stage_extra_lens,
    // the P/V authority this example tracks).
    for (i, &(_, w)) in mprove::memstages::ohf_chunks(a_rom).iter().enumerate() {
        extra.push((mprove::memstages::AUX_OHFC + i as u32, log_t as usize + w));
    }
    let mut stage_claims: Vec<(u32, Vec<mfield::tower256::F256>, mfield::tower256::F256)> =
        _owt_claims
            .into_iter()
            .map(|(c, pt, v)| {
                (
                    c,
                    pt.iter().map(|&x| mprove::memwire::fk256(x)).collect(),
                    mprove::memwire::fk256(v),
                )
            })
            .collect();
    stage_claims.extend(shout_claims);
    let rom_log = ((1usize << a_rom) * (width as usize).next_power_of_two())
        .max(1 << 13)
        .trailing_zeros() as u32;
    let rom_params_log = rom_log - 7;
    let (l, pcs_len) = {
        let (_, _, l) = mprove::pcs::mosaic_layout_for(a_rom, log_t, &extra).unwrap();
        let n_rounds = l;
        let pcs_len =
            mprove::pcs::pcs_wire_len(&p.mosaic_section, n_rounds, rom_log as usize + 6).unwrap();
        (l, pcs_len)
    };
    let pcs = mprove::pcs::pcs_proof_from_bytes(&p.mosaic_section[..pcs_len], log_t, a_rom, &extra)
        .unwrap();
    let claims_v: Vec<mpoly::VirtualClaim> = claims;
    mprove::pcs::verify_pcs(
        a_rom,
        log_t,
        &extra,
        &claims_v,
        &stage_claims,
        &pcs,
        &mut ts,
    )
    .unwrap();
    let t_pcs = t0.elapsed();

    // ROM opening.
    let t0 = Instant::now();
    let rom_open = mprove::pcs::bit_table_opening_from_bytes(
        &p.mosaic_section[pcs_len..],
        rom_params_log,
        rom_log as usize,
    )
    .unwrap();
    mprove::pcs::verify_bit_table_claims(
        &rom_claims,
        &vk.cm_rom,
        &rom_open,
        rom_params_log,
        &mut ts,
    )
    .unwrap();
    let t_rom = t0.elapsed();
    eprintln!(
        "stages_ms: pcs={} (l={}) rom_open={} total_ex_prove={}",
        t_pcs.as_millis(),
        l,
        t_rom.as_millis(),
        (t_dual + t_x + t_abs + t_vs + t_tape + t_shout + t_pcs + t_rom).as_millis()
    );
}
