//! Native generated-CPU scenarios for the private, unactivated consumer.
//! This test compiles the owned module without changing lib/C3 ownership.
#![allow(dead_code)]
#[path = "../src/tape_consumer.rs"]
mod tape_consumer;

use marith::layout::{Layout, SegId};
use mfield::{tower256::F256, K};
use mhash::Transcript;
use mprove::{memstages, memwire256};
use mspartan::WitnessBits;
use tape_consumer::*;

fn point(n: usize, seed: u128) -> Vec<F256> {
    (0..n)
        .map(|i| F256 {
            lo: K((seed + i as u128 + 7).rotate_left(43)),
            hi: K((seed + i as u128 + 29).rotate_left(91)),
        })
        .collect()
}
fn addi(rd: u32, rs1: u32, imm: i32) -> u32 {
    (((imm as u32) & 4095) << 20) | (rs1 << 15) | (rd << 7) | 0x13
}
fn guest_image(writes: &[u32], reads: bool) -> Vec<u8> {
    let mut words = Vec::new();
    if reads {
        for off in [8, 0, 31, 32, -1, 8, 30] {
            words.extend([addi(10, 0, off), addi(17, 0, 2), 0x73]);
        }
    }
    for (i, &length) in writes.iter().enumerate() {
        words.extend([
            addi(10, 0, (0x321 + i * 13) as i32),
            addi(11, 0, length as i32),
            addi(17, 0, 3),
            0x73,
        ]);
    }
    words.extend([addi(10, 0, 0), addi(17, 0, 93), 0x73]);
    let code = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    mvm::elf::testutil::build_test_elf(0x1000, &[(0x1000, mvm::elf::PF_R | mvm::elf::PF_X, code)])
}
fn guest(writes: &[u32], reads: bool) -> mvm::elf::Program {
    mvm::elf::load(&guest_image(writes, reads)).unwrap()
}
fn witness(prog: &mvm::elf::Program, log_t: u32) -> (WitnessBits, Layout, [u8; 32], Vec<u8>) {
    let input = std::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(7));
    let exp = mvm::virt::expand(prog).unwrap();
    let mut records = Vec::new();
    let out = match mvm::micro::run_micro_with(prog, &exp, input, 1 << log_t, &mut |r| {
        records.push(r.clone())
    })
    .unwrap()
    {
        mvm::micro::MicroEnd::Halted { output, .. } => output,
        _ => panic!("generated program did not halt"),
    };
    let sys = mprove::protocol3::build_vs_with_records(prog, &records, &input).unwrap();
    assert_eq!(sys.log_t, log_t);
    (
        sys.w_rows,
        Layout::new(sys.a_rom, 30, sys.log_t),
        input,
        out,
    )
}
fn roots(layout: &Layout) -> Vec<SourceRoot> {
    required_sources(layout.a_rom, layout.log_t)
        .unwrap()
        .into_iter()
        .map(|key| SourceRoot {
            key,
            root: [0x67; 32],
        })
        .collect()
}

/// Independent ordinary multilinear fold, with no equality-table or consumer code.
fn direct(table: Vec<F256>, p: &[F256]) -> F256 {
    assert_eq!(table.len(), 1 << p.len());
    let mut table = table;
    for &r in p {
        for i in 0..table.len() / 2 {
            table[i] = table[2 * i].add(r.mul(table[2 * i].add(table[2 * i + 1])));
        }
        table.truncate(table.len() / 2);
    }
    table[0]
}
fn incoming(w: &WitnessBits, layout: &Layout, p: Vec<F256>) -> ComponentClaim {
    let base = layout.col_base(SegId::Tape) as usize;
    let table = (0..w.rows() * 128)
        .map(|i| F256::from_k(K(w.bit(i / 128, base + i % 128) as u128)))
        .collect();
    let value = direct(table, &p);
    (SegId::Tape.code(), p, value)
}
fn assert_source_values(w: &WitnessBits, residual: &ConditionalReduction) {
    for c in &residual.claims {
        let k = c.source.key.column_vars as usize;
        let mut offset = 0;
        for (i, &r) in c.point[..k].iter().enumerate() {
            assert!(r == F256::ZERO || r == F256::ONE);
            if r == F256::ONE {
                offset |= 1 << i;
            }
        }
        let column = c.source.key.absolute_start as usize + offset;
        // Specialize the independently checked Boolean column coordinates,
        // then use ordinary direct MLE on the complete cycle column.
        let table = (0..w.rows())
            .map(|u| F256::from_k(K(w.bit(u, column) as u128)))
            .collect();
        assert_eq!(
            direct(table, &c.point[k..]),
            c.value,
            "source {:?}",
            c.source.key
        );
        assert!(c.point[c.source.key.column_vars as usize..]
            .iter()
            .all(|r| r.hi != K::ZERO));
    }
    assert_eq!(
        residual.conditional_error_numerator,
        11 * w.rows().trailing_zeros() as u64 + 1
    );
    assert!(residual
        .premises
        .contains(&RequiredPremise::Full64EcallA1Register11ThirdRead));
    assert!(residual.require_production_authentication().is_err());
}

fn changed(w: &WitnessBits, flips: &[(usize, usize)]) -> WitnessBits {
    let mut rows: Vec<Vec<u8>> = (0..w.rows())
        .map(|u| (0..w.w_vars()).map(|c| w.bit(u, c)).collect())
        .collect();
    for &(u, c) in flips {
        rows[u][c] ^= 1;
    }
    WitnessBits::from_bits(&rows, w.w_vars())
}

#[test]
fn individual_length_valid_padding_and_off_read_obligations_reject() {
    let (w, layout, input, output) = witness(&guest(&[1, 2, 3, 4, 5, 6, 7, 8], true), 7);
    let p = point(14, 92);
    let sources = roots(&layout);
    let tape_base = layout.col_base(SegId::Tape) as usize;
    let canonical = incoming(&w, &layout, p.clone());
    let (canonical_proof, _) = roundtrip(&w, &layout, &input, &output, &canonical);
    for col in [0, 63, 64, 65, 66, 67, 68, 69, 127] {
        let mutated = changed(&w, &[(0, tape_base + col)]);
        let claim = incoming(&mutated, &layout, p.clone());
        let statement = Statement {
            a_rom: layout.a_rom,
            log_t: layout.log_t,
            input: &input,
            output: &output,
            incoming: &claim,
            sources: &sources,
        };
        assert!(
            prove(
                &statement,
                &mutated,
                &mut Transcript::new("Tape-consumer-native-props")
            )
            .is_err(),
            "Tape column{col}"
        );
        assert!(
            verify(
                &statement,
                &canonical_proof,
                &mut Transcript::new("Tape-consumer-native-props")
            )
            .is_err(),
            "malformed full Tape column{col} claim"
        );
    }
    let cols = marith::cols::Cols::new(layout.clone());
    let write = (0..w.rows())
        .find(|&u| w.bit(u, cols.tape_valid() as usize) != 0)
        .unwrap();
    let off_read = (0..w.rows())
        .find(|&u| {
            w.bit(
                u,
                cols.fl(marith::layout::flags_bits::ECALL_OH + marith::visa::ecall_kind::READ_INPUT)
                    as usize,
            ) == 0
        })
        .unwrap();
    let claim = incoming(&w, &layout, p);
    for flips in [
        vec![(write, cols.a(marith::visa::alu_bits::EC_A1, 63) as usize)],
        vec![(write, cols.a(marith::visa::alu_bits::TAPEOH, 0) as usize)],
        vec![(off_read, cols.a(marith::visa::alu_bits::ECIN, 0) as usize)],
        vec![(write, cols.fl(marith::layout::flags_bits::HALTED) as usize)],
    ] {
        let mutated = changed(&w, &flips);
        let statement = Statement {
            a_rom: layout.a_rom,
            log_t: layout.log_t,
            input: &input,
            output: &output,
            incoming: &claim,
            sources: &sources,
        };
        assert!(prove(
            &statement,
            &mutated,
            &mut Transcript::new("Tape-consumer-native-props")
        )
        .is_err());
    }
}

#[test]
fn long_public_output_and_halted_tail_preserve_full_tape() {
    let (w, layout, input, output) = witness(&guest(&vec![8; 625], true), 12);
    assert_eq!(output.len(), 5000);
    let claim = incoming(&w, &layout, point(19, 161));
    roundtrip(&w, &layout, &input, &output, &claim);
}

#[test]
fn exact_current_producer_tape_and_scan_endpoints_round_trip() {
    let (w, layout, input, output) = witness(&guest(&[1, 3, 8], true), 7);
    let tt = memstages::build_tape_tables(
        &w,
        layout.col_base(SegId::Tape) as usize,
        &output,
        layout.log_t,
    )
    .unwrap();
    let mut bits = msumcheck::BitTab::zeroed(w.rows() * 128);
    for u in 0..w.rows() {
        for c in 0..128 {
            if w.bit(u, layout.col_base(SegId::Tape) as usize + c) != 0 {
                bits.set_bit(u * 128 + c);
            }
        }
    }
    let mut ts = Transcript::new("Tape-consumer-producer-endpoints");
    let (tape, pclaims) = memstages::prove_tape(
        &tt,
        SegId::Tape.code(),
        7,
        &std::sync::Arc::new(bits),
        &mut ts,
    )
    .unwrap();
    let trace = mmem::twist::TwistTrace {
        n: layout.log_t as usize,
        a: 1,
        read_addrs: vec![vec![0; w.rows()]],
        write_addrs: vec![0; w.rows()],
        incs: (0..w.rows())
            .map(|u| tt.f_off[u].0 as u64 ^ tt.f_offs[u].0 as u64)
            .collect(),
        m0: vec![0; 2],
    };
    let scan = memwire256::twist_stage_prove(
        &mut ts,
        &trace,
        &producer::scan_params(layout.log_t),
        &[],
        producer::scan_codes(),
    );
    let packet = producer::verify(
        layout.log_t,
        &output,
        &tape,
        &scan.proof,
        &mut Transcript::new("Tape-consumer-producer-endpoints"),
    )
    .unwrap();
    assert_eq!(
        pclaims
            .iter()
            .filter(|c| c.0 == SegId::Tape.code())
            .cloned()
            .collect::<Vec<_>>(),
        packet.tape
    );
    assert_eq!(
        pclaims
            .iter()
            .filter(|c| c.0 != SegId::Tape.code())
            .cloned()
            .collect::<Vec<_>>(),
        packet.tape_auxiliary
    );
    let actual_scan: Vec<_> = scan
        .claims
        .iter()
        .map(|c| (c.code, c.point.clone(), c.value))
        .collect();
    assert_eq!(actual_scan, packet.scan);
    let mut lowered = Vec::new();
    for claim in &packet.tape {
        assert_eq!(incoming(&w, &layout, claim.1.clone()), *claim);
        lowered.push(roundtrip(&w, &layout, &input, &output, claim).1);
    }
    assert!(packet
        .remaining_claims(&lowered[..lowered.len() - 1])
        .is_err());
    let mut wrong = lowered.clone();
    wrong.swap(0, 1);
    assert!(packet.remaining_claims(&wrong).is_err());
    let remaining = packet.remaining_claims(&lowered).unwrap();
    assert_eq!(
        &remaining.producer[..packet.tape_auxiliary.len()],
        &packet.tape_auxiliary
    );
    assert!(remaining.producer.iter().all(|c| c.0 != SegId::Tape.code()));
    println!(
        "PRODUCER ENDPOINTS tape={} auxiliary={} scan={} source={}",
        packet.tape.len(),
        packet.tape_auxiliary.len(),
        packet.scan.len(),
        remaining.sources.len()
    );
}

#[test]
fn actual_earlier_mosaic_root_opens_exact_source_residuals_but_a1_remains_open() {
    let (w, layout, input, output) = witness(&guest(&[3, 8], true), 7);
    let prepared = mprove::pcs::prepare_pcs(&w, layout.a_rom, layout.log_t, vec![]).unwrap();
    let root = prepared.cm_g;
    drop(prepared);
    let (ml, _, l) = mprove::pcs::mosaic_layout_for(layout.a_rom, layout.log_t, &[]).unwrap();
    let components: Vec<Vec<u8>> = layout
        .seg_subcubes()
        .iter()
        .map(|sc| {
            let width = 1usize << sc.log_len;
            (0..w.rows() * width)
                .map(|i| w.bit(i / width, sc.start as usize + i % width))
                .collect()
        })
        .collect();
    let refs: Vec<_> = components.iter().map(|c| c.as_slice()).collect();
    let g = mpcs::ringswitch::pack_bits(&mpcs::mosaic::build_g(&ml, &refs));
    let params = mpcs::params::params_for_log_len((l - mpcs::ringswitch::PACK_VARS) as u32);
    let (independent_root, matrix) = mpcs::commit::commit(&g, &params);
    assert_eq!(root, independent_root);
    let sources: Vec<_> = required_sources(layout.a_rom, layout.log_t)
        .unwrap()
        .into_iter()
        .map(|key| SourceRoot { key, root })
        .collect();
    let claim = incoming(&w, &layout, point(14, 199));
    let statement = Statement {
        a_rom: layout.a_rom,
        log_t: layout.log_t,
        input: &input,
        output: &output,
        incoming: &claim,
        sources: &sources,
    };
    let mut ts = Transcript::new("Tape-consumer-real-PCS");
    let (proof, residual) = prove(&statement, &w, &mut ts).unwrap();
    assert_source_values(&w, &residual);
    assert!(residual
        .legacy_component_claims(layout.a_rom, layout.log_t)
        .is_err());
    let mut claims = residual.indexed_claims(layout.a_rom, layout.log_t).unwrap();
    let absorb = |tr: &mut Transcript, claims: &mut Vec<(usize, Vec<F256>, F256)>| {
        claims.sort_by_key(|(i, p, v)| {
            (
                *i,
                p.iter().map(|r| r.canonical_bytes()).collect::<Vec<_>>(),
                v.canonical_bytes(),
            )
        });
        for (i, p, v) in claims.iter() {
            tr.absorb_u32(mhash::dom::MOSAIC, *i as u32);
            for &r in p {
                tr.absorb_field256(mhash::dom::MOSAIC, r);
            }
            tr.absorb_field256(mhash::dom::MOSAIC, *v);
        }
    };
    absorb(&mut ts, &mut claims);
    let batch = mpcs::mosaic::prove_batch_packed(&mut ts, &ml, &g, &claims);
    let (ring, rp, rv) =
        mpcs::ringswitch::prove_ringswitch_with_eval_packed(&mut ts, &g, &batch.r_G, batch.v_G);
    let mut lig = mpcs::evalarg::LigeritoProver::with_matrix(params.clone(), g, matrix);
    let opening = lig.open(&mut ts, &rp, rv);
    let mut tv = Transcript::new("Tape-consumer-real-PCS");
    let verified = verify(&statement, &proof, &mut tv).unwrap();
    assert_eq!(verified, residual);
    let mut vclaims = verified.indexed_claims(layout.a_rom, layout.log_t).unwrap();
    absorb(&mut tv, &mut vclaims);
    let rho =
        mpcs::mosaic::verify_batch(&mut tv, &ml, &vclaims, &batch.round_msgs, batch.v_G).unwrap();
    assert_eq!(rho, batch.r_G);
    let (vp, vv) = mpcs::ringswitch::check_ringswitch(&mut tv, &rho, batch.v_G, &ring).unwrap();
    assert_eq!((rp, rv), (vp.clone(), vv));
    assert!(mpcs::evalarg::verify(
        &params, &root, &vp, vv, &opening, &mut tv
    ));
    // Reuse the fixed proof with each malformed exact request list. The
    // current indexed Mosaic verifier must compute and reject each claim.
    for mutation in 0..4 {
        let mut t = Transcript::new("Tape-consumer-real-PCS");
        let r = verify(&statement, &proof, &mut t).unwrap();
        let mut bad = r.indexed_claims(layout.a_rom, layout.log_t).unwrap();
        match mutation {
            0 => bad[0].2 = bad[0].2.add(F256::ONE),
            1 => bad[0].1[0] = bad[0].1[0].add(F256::ONE),
            2 => bad[0].0 = (bad[0].0 + 1) % ml.n_components(),
            _ => {
                bad.pop();
            }
        }
        absorb(&mut t, &mut bad);
        assert!(
            mpcs::mosaic::verify_batch(&mut t, &ml, &bad, &batch.round_msgs, batch.v_G).is_err()
        );
    }
    assert!(verified.require_production_authentication().is_err());
    println!(
        "SOURCE PCS OPENED {} exact residuals; a1 register11 production edge OPEN; root={:02x?}",
        claims.len(),
        root
    );
}

#[test]
fn proof_codec_full_high_limbs_exact_degrees_and_hostile_lengths() {
    let (w, layout, input, output) = witness(&guest(&[5], true), 7);
    let claim = incoming(&w, &layout, point(14, 231));
    let (proof, _) = roundtrip(&w, &layout, &input, &output, &claim);
    let bytes = proof.to_bytes(layout.a_rom, layout.log_t).unwrap();
    assert_eq!(
        TapeConsumerProof::from_bytes(&bytes, layout.a_rom, layout.log_t).unwrap(),
        proof
    );
    for n in [0, 7, 8, 15, 16, bytes.len() - 1] {
        assert!(TapeConsumerProof::from_bytes(&bytes[..n], layout.a_rom, layout.log_t).is_err());
    }
    let mut bad = bytes.clone();
    bad.push(0);
    assert!(TapeConsumerProof::from_bytes(&bad, layout.a_rom, layout.log_t).is_err());
    bad = bytes.clone();
    bad[0] ^= 1;
    assert!(TapeConsumerProof::from_bytes(&bad, layout.a_rom, layout.log_t).is_err());
    assert!(TapeConsumerProof::from_bytes(&bytes, layout.a_rom, 25).is_err());
    let mut malformed = proof.clone();
    malformed.tape.rounds[0].pop();
    assert!(malformed.to_bytes(layout.a_rom, layout.log_t).is_err());
    bad = bytes.clone();
    bad[16 + 16] ^= 1;
    let changed = TapeConsumerProof::from_bytes(&bad, layout.a_rom, layout.log_t).unwrap();
    assert_ne!(changed.tape.rounds[0][0].hi, proof.tape.rounds[0][0].hi);
    let sources = roots(&layout);
    let statement = Statement {
        a_rom: layout.a_rom,
        log_t: layout.log_t,
        input: &input,
        output: &output,
        incoming: &claim,
        sources: &sources,
    };
    assert!(verify(
        &statement,
        &changed,
        &mut Transcript::new("Tape-consumer-native-props")
    )
    .is_err());
    println!(
        "TAPE CONSUMER LOCAL CODEC {}bytes exact degree3/7 fullF256",
        bytes.len()
    );
}

#[test]
fn real_c3_transcript_producer_endpoints_lower_without_activation() {
    use mprove::{c3, memwire256 as mw, protocol3};
    let prog = guest(&[1, 3, 8], true);
    let input = std::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(7));
    let vk = mprove::preprocess::preprocess(&prog).unwrap().vk;
    let proof = c3::prove_c3(&prog, &input, 256).unwrap();
    let bytes = c3::c3_to_bytes(&proof);
    c3::verify_c3_for_cycles(&vk, &input, &proof.output, &bytes, 256).unwrap();
    let cm: [u8; 32] = proof.mosaic_section[..32].try_into().unwrap();
    let mut ts = Transcript::new(c3::C3_TRANSCRIPT);
    c3::bind_c3_statement(
        &mut ts,
        &vk,
        &input,
        &proof.output,
        proof.log2_t,
        proof.retired,
        proof.requested_cycles,
        &cm,
    )
    .unwrap();
    let vs_claims = protocol3::verify_vs(
        vk.log_rows_rom,
        proof.log2_t,
        &input,
        &protocol3::vs_proof_from_bytes(&proof.vs_section).unwrap(),
        &mut ts,
    )
    .unwrap();
    let regs = mw::TwistStageParams {
        a: mw::REGS_A,
        d: mw::REGS_D,
        n: proof.log2_t as usize,
        p: 2,
        log_words: 0,
        regs: true,
        inc_code: mw::AUX_INC_REGS,
        prior_row_low: false,
    };
    mw::twist_stage_verify(
        &mut ts,
        &regs,
        &[SegId::Rs1v.code(), SegId::Rs2v.code(), SegId::Rdv.code()],
        &mw::twist_stage_from_bytes(&proof.regs_section).unwrap(),
    )
    .unwrap();
    let ram = mw::TwistStageParams {
        a: mw::RAM_A,
        d: mw::RAM_D,
        n: proof.log2_t as usize,
        p: 1,
        log_words: vk.log_words_ram as usize,
        regs: false,
        inc_code: mw::AUX_INC_RAM,
        prior_row_low: false,
    };
    mw::twist_stage_verify(
        &mut ts,
        &ram,
        &[SegId::RamR.code(), SegId::RamWv.code()],
        &mw::twist_stage_from_bytes(&proof.ram_section).unwrap(),
    )
    .unwrap();
    let tape = memstages::tape_stage_from_bytes(&proof.tape_section).unwrap();
    let scan = mw::twist_stage_from_bytes(&proof.scan_section).unwrap();
    let packet = producer::verify(proof.log2_t, &proof.output, &tape, &scan, &mut ts).unwrap();
    let sys = protocol3::build_vs(&prog, &input, 256).unwrap();
    assert_eq!(sys.log_t, proof.log2_t);
    let layout = Layout::new(sys.a_rom, 30, sys.log_t);
    let sources: Vec<_> = required_sources(layout.a_rom, layout.log_t)
        .unwrap()
        .into_iter()
        .map(|key| SourceRoot { key, root: cm })
        .collect();
    let vs_tape: Vec<_> = vs_claims
        .iter()
        .filter(|c| c.poly == mpoly::PolyId::Segment(SegId::Tape.code()))
        .map(|c| from_vs_claim(layout.log_t, c).unwrap())
        .collect();
    assert_eq!(vs_tape.len(), 1);
    assert!(vs_tape[0].1.iter().all(|r| r.hi != K::ZERO));
    let mut incoming_claims = packet.tape.clone();
    incoming_claims.extend(vs_tape.iter().cloned());
    let mut reductions = Vec::new();
    let packet_dir =
        std::env::var_os("MAGNETAR_TAPE_CONSUMER_PACKET_DIR").map(std::path::PathBuf::from);
    if let Some(dir) = &packet_dir {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("program.elf"), guest_image(&[1, 3, 8], true)).unwrap();
        std::fs::write(dir.join("input.bin"), input).unwrap();
        std::fs::write(dir.join("vk.bin"), vk.to_bytes()).unwrap();
        std::fs::write(dir.join("c3.proof"), &bytes).unwrap();
        let public = format!(
            "{{\"program\":\"{}\",\"input\":\"{}\",\"output\":\"{}\"}}",
            hex(&vk.program_sha256),
            hex(&input),
            hex(&proof.output)
        );
        std::fs::write(dir.join("public.json"), public).unwrap();
    }
    let mut saved = Vec::new();
    for (index, claim) in incoming_claims.iter().enumerate() {
        assert_eq!(incoming(&sys.w_rows, &layout, claim.1.clone()), *claim);
        let statement = Statement {
            a_rom: layout.a_rom,
            log_t: layout.log_t,
            input: &input,
            output: &proof.output,
            incoming: claim,
            sources: &sources,
        };
        let mut p = Transcript::new("C3-endpoints-Tape-consumer-conditional");
        let (lower, expected) = prove(&statement, &sys.w_rows, &mut p).unwrap();
        let serialized = lower.to_bytes(layout.a_rom, layout.log_t).unwrap();
        if let Some(dir) = &packet_dir {
            std::fs::write(dir.join(format!("lower-{index}.bin")), &serialized).unwrap();
        }
        let lower = TapeConsumerProof::from_bytes(&serialized, layout.a_rom, layout.log_t).unwrap();
        let actual = verify(
            &statement,
            &lower,
            &mut Transcript::new("C3-endpoints-Tape-consumer-conditional"),
        )
        .unwrap();
        assert_eq!(actual, expected);
        assert_source_values(&sys.w_rows, &actual);
        let indexed = actual.indexed_claims(layout.a_rom, layout.log_t).unwrap();
        let claims=actual.claims.iter().zip(indexed).map(|(c,(i,_,_))|format!(
            "{{\"component_index\":{i},\"component_code\":{},\"absolute_start\":{},\"column_vars\":{},\"root\":\"{}\",\"point\":{},\"value\":\"{}\"}}",
            c.source.key.component,c.source.key.absolute_start,c.source.key.column_vars,hex(&c.source.root),json_point(&c.point),hex(&c.value.canonical_bytes()))).collect::<Vec<_>>().join(",");
        saved.push(format!("{{\"proof_file\":\"lower-{index}.bin\",\"incoming_code\":{},\"incoming_point\":{},\"incoming_value\":\"{}\",\"source_claims\":[{}]}}",claim.0,json_point(&claim.1),hex(&claim.2.canonical_bytes()),claims));
        reductions.push(actual);
    }
    let remaining = packet
        .remaining_claims(&reductions[..packet.tape.len()])
        .unwrap();
    let source_total: usize = reductions.iter().map(|r| r.claims.len()).sum();
    assert_eq!(remaining.sources.len(), 744);
    assert_eq!(vk.to_bytes().len(), 155);
    if let Some(dir) = &packet_dir {
        let manifest=format!("{{\"classification\":\"verified conditional reduction; C3 activation NONE; third read and exact indexed adapter OPEN\",\"a_rom\":{},\"log_t\":{},\"requested_cycles\":256,\"retired\":{},\"input\":\"{}\",\"output\":\"{}\",\"early_cm_g\":\"{}\",\"tape_count\":{},\"vs_tape_count\":1,\"auxiliary_count\":{},\"scan_count\":{},\"reductions\":[{}]}}",layout.a_rom,layout.log_t,proof.retired,hex(&input),hex(&proof.output),hex(&cm),packet.tape.len(),packet.tape_auxiliary.len(),packet.scan.len(),saved.join(","));
        std::fs::write(dir.join("packet.json"), manifest).unwrap();
    }
    println!("ACTUAL C3 ENDPOINTS logT={} retired={} proof={} VK={} Tape={} VS-Tape={} aux={} scan={} source={}; activation NONE",proof.log2_t,proof.retired,bytes.len(),vk.to_bytes().len(),packet.tape.len(),vs_tape.len(),packet.tape_auxiliary.len(),packet.scan.len(),source_total);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn json_point(p: &[F256]) -> String {
    format!(
        "[{}]",
        p.iter()
            .map(|r| format!("\"{}\"", hex(&r.canonical_bytes())))
            .collect::<Vec<_>>()
            .join(",")
    )
}
fn roundtrip(
    w: &WitnessBits,
    layout: &Layout,
    input: &[u8; 32],
    output: &[u8],
    claim: &ComponentClaim,
) -> (TapeConsumerProof, ConditionalReduction) {
    let sources = roots(layout);
    let statement = Statement {
        a_rom: layout.a_rom,
        log_t: layout.log_t,
        input,
        output,
        incoming: claim,
        sources: &sources,
    };
    let (proof, a) = prove(
        &statement,
        w,
        &mut Transcript::new("Tape-consumer-native-props"),
    )
    .unwrap();
    let b = verify(
        &statement,
        &proof,
        &mut Transcript::new("Tape-consumer-native-props"),
    )
    .unwrap();
    assert_eq!(a, b);
    assert_source_values(w, &b);
    assert!(proof.tape.rounds.iter().all(|r| r.len() == 4));
    assert!(proof.semantics.rounds.iter().all(|r| r.len() == 8));
    (proof, b)
}

#[test]
fn full_domain_tape_and_exact_source_points_on_real_generated_cpu() {
    for (writes, reads) in [(vec![], false), (vec![], true), ((1..=8).collect(), true)] {
        let (w, layout, input, output) = witness(&guest(&writes, reads), 7);
        let claim = incoming(&w, &layout, point(7 + layout.log_t as usize, 39));
        roundtrip(&w, &layout, &input, &output, &claim);
    }
}

#[test]
fn full_claim_points_roots_and_final_messages_fail_closed() {
    let (w, layout, input, output) = witness(&guest(&[1, 3, 8], true), 7);
    let claim = incoming(&w, &layout, point(14, 57));
    let (proof, _) = roundtrip(&w, &layout, &input, &output, &claim);
    let sources = roots(&layout);
    let rejection = |c: &ComponentClaim, s: &[SourceRoot], p: &TapeConsumerProof, out: &[u8]| {
        let statement = Statement {
            a_rom: layout.a_rom,
            log_t: layout.log_t,
            input: &input,
            output: out,
            incoming: c,
            sources: s,
        };
        assert!(verify(
            &statement,
            p,
            &mut Transcript::new("Tape-consumer-native-props")
        )
        .is_err());
    };
    let mut bad = claim.clone();
    bad.2 = bad.2.add(F256::ONE);
    rejection(&bad, &sources, &proof, &output);
    bad = claim.clone();
    bad.1[1] = bad.1[1].add(F256::ONE);
    rejection(&bad, &sources, &proof, &output);
    bad = claim.clone();
    bad.0 = SegId::Alu.code();
    rejection(&bad, &sources, &proof, &output);
    bad = claim.clone();
    bad.1.pop();
    rejection(&bad, &sources, &proof, &output);
    let mut sr = sources.clone();
    sr.pop();
    rejection(&claim, &sr, &proof, &output);
    sr = sources.clone();
    sr[0].root[0] ^= 1;
    rejection(&claim, &sr, &proof, &output);
    sr = sources.clone();
    sr[0].key.absolute_start ^= 1;
    rejection(&claim, &sr, &proof, &output);
    let mut p = proof.clone();
    p.tape.evaluations[0] = p.tape.evaluations[0].add(F256::ONE);
    rejection(&claim, &sources, &p, &output);
    p = proof.clone();
    p.semantics.rounds[0][0].hi.0 ^= 1;
    rejection(&claim, &sources, &p, &output);
    p = proof.clone();
    p.semantics.evaluations.pop();
    rejection(&claim, &sources, &p, &output);
    let mut out = output.clone();
    out[0] ^= 1;
    rejection(&claim, &sources, &proof, &out);
}
