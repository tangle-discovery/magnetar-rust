use super::*;
use crate::{ecall_a1, memwire256, protocol3};
use total::{ProgramClaims, ProgramTable};

#[test]
fn public_full_registry_mapping_preserves_each_direct_subcube() {
    let mut cases = 0;
    for a_rom in 1..=30 {
        for log_t in [0, 3, 16, 24] {
            let full = Layout::new(a_rom, 30, log_t).seg_subcubes();
            let g = Geometry::new(a_rom, log_t, &[(100, log_t as usize + 3)]).unwrap();
            let mut compact = 0;
            for (full_index, cube) in full.iter().enumerate() {
                let point = vec![F256::ZERO; log_t as usize + cube.log_len as usize];
                let claim = (
                    ecall_a1::EXACT_COMPONENT | full_index as u32,
                    point.clone(),
                    F256::ONE,
                );
                if is_direct(cube.id.unwrap()).unwrap() {
                    assert_eq!(g.full_to_direct(full_index), Some(compact));
                    let routed = g.route_stages(&[claim]).unwrap();
                    assert_eq!(
                        routed[0],
                        (ecall_a1::EXACT_COMPONENT | compact as u32, point, F256::ONE)
                    );
                    assert_eq!(g.codes[compact], cube.id.unwrap().code());
                    assert_eq!(
                        g.layout.log_len(compact),
                        log_t as usize + cube.log_len as usize
                    );
                    compact += 1;
                } else {
                    assert_eq!(g.full_to_direct(full_index), None);
                    assert!(g.route_stages(&[claim]).is_err());
                }
            }
            assert!(g
                .route_stages(&[(
                    ecall_a1::EXACT_COMPONENT | full.len() as u32,
                    vec![],
                    F256::ZERO
                )])
                .is_err());
            assert_eq!(g.codes.len(), compact + 1);
            assert_eq!(g.codes[compact], 100);
            cases += 1;
        }
    }
    for extra in [
        vec![(100, 0)],
        vec![(100, 44)],
        vec![(100, 3), (100, 4)],
        vec![(SegId::Alu.code(), 3)],
        vec![(ecall_a1::EXACT_COMPONENT, 3)],
    ] {
        assert!(Geometry::new(6, 3, &extra).is_err());
    }
    assert!(Geometry::new(0, 3, &[]).is_err());
    assert!(Geometry::new(6, 25, &[]).is_err());
    println!("DIRECT_PCS_FULL_INDEX_GEOMETRIES={cases}");
}

// This is a real direct-PCS and A1 composition scenario, not a claim that the
// omitted virtual owners have been discharged. Root owns their C3 integration.
#[test]
fn real_vs_and_a1_sources_enter_one_direct_total_argument() {
    let bytes = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../guests/committed/fibonacci.elf"),
    )
    .unwrap();
    let program = mvm::elf::load(&bytes).unwrap();
    let seed = [0x39; 32];
    let pp = crate::preprocess::preprocess(&program).unwrap();
    let expanded = mvm::virt::expand(&program).unwrap();
    let records = protocol3::run_guest(&program, &expanded, seed, 4096).unwrap();
    let sys = protocol3::build_vs_with_records(&program, &records, &seed).unwrap();
    let layout = Layout::new(sys.a_rom, 30, sys.log_t);
    let regs = memwire256::build_mem_witness(&records, sys.log_t).regs;
    let params = memwire256::TwistStageParams {
        a: 6,
        d: 2,
        n: regs.n,
        p: 2,
        log_words: 0,
        regs: true,
        inc_code: memwire256::AUX_INC_REGS,
        prior_row_low: false,
    };
    let aux = memwire256::build_twist_aux(&regs, &params);
    let extras = || {
        aux.iter()
            .map(|(code, tab)| (*code, ExtraTab::Packed(tab.clone())))
            .collect()
    };
    let prepared = prepare(&sys.w_rows, sys.a_rom, sys.log_t, extras()).unwrap();
    let geometry = prepared.geometry.clone();
    let cm = prepared.commitment();
    // Literal source-bit conservation against the full witness and auxiliaries.
    let g = &prepared.pcs.g;
    let full = layout.seg_subcubes();
    for (ci, &fi) in geometry.selected.iter().enumerate() {
        let cube = &full[fi];
        for row in 0..sys.w_rows.rows() {
            for col in 0..1usize << cube.log_len {
                let target = geometry.layout.block_start(ci) + (row << cube.log_len) + col;
                assert_eq!(
                    ((g[target >> 7].0 >> (target & 127)) & 1) as u8,
                    sys.w_rows.bit(row, cube.start as usize + col)
                );
            }
        }
    }
    // Changing ONLY virtual source columns leaves the direct commitment fixed.
    let mut changed = Vec::new();
    for row in 0..sys.w_rows.rows() {
        let mut bits: Vec<_> = (0..sys.w_rows.w_vars())
            .map(|col| sys.w_rows.bit(row, col))
            .collect();
        for cube in &full {
            if !is_direct(cube.id.unwrap()).unwrap() {
                for col in cube.start as usize..(cube.start + (1 << cube.log_len)) as usize {
                    bits[col] ^= 1;
                }
            }
        }
        changed.push(bits);
    }
    let changed = mspartan::WitnessBits::from_bits(&changed, sys.w_rows.w_vars());
    assert_eq!(
        prepare(&changed, sys.a_rom, sys.log_t, extras())
            .unwrap()
            .commitment(),
        cm
    );

    let prefix = || {
        let mut tr = Transcript::new("direct-total-real-VS-A1-v1");
        tr.absorb_bytes(dom::PROOF_INIT, &pp.vk.to_bytes());
        tr.absorb_bytes(dom::PROOF_INIT, &seed);
        tr.absorb_bytes(dom::PCS, &cm);
        tr
    };
    let mut tp = prefix();
    let mut tv = prefix();
    let (vsp, _) = protocol3::prove_vs(&sys, &seed, &mut tp).unwrap();
    let all_vs = protocol3::verify_vs(sys.a_rom, sys.log_t, &seed, &vsp, &mut tv).unwrap();
    let vs: Vec<_> = all_vs
        .iter()
        .zip(&full)
        .filter(|(_, c)| is_direct(c.id.unwrap()).unwrap())
        .map(|(c, _)| c.clone())
        .collect();
    let a1base = layout.col_base(SegId::Alu) as usize + marith::visa::alu_bits::EC_A1 as usize;
    let a1: Vec<_> = (0..sys.w_rows.rows())
        .map(|j| (0..64).fold(0u64, |v, b| v | (sys.w_rows.bit(j, a1base + b) as u64) << b))
        .collect();
    let (a1p, a1pc) = ecall_a1::prove(&mut tp, &layout, &a1, &regs).unwrap();
    let a1vc = ecall_a1::verify(&mut tv, &layout, &a1p).unwrap();
    let mut stages: Vec<_> = a1vc
        .iter()
        .map(|c| (c.code, c.point.clone(), c.value))
        .collect();
    assert!(stages.iter().any(|c| c.0 & ecall_a1::EXACT_COMPONENT != 0));
    for (p, v) in a1pc.iter().zip(&a1vc) {
        assert_eq!((p.code, &p.point, p.value), (v.code, &v.point, v.value));
    }
    for (code, tab) in &aux {
        let point: Vec<_> = (0..tab.bits.trailing_zeros())
            .map(|_| tp.challenge_field256(dom::MOSAIC))
            .collect();
        for &x in &point {
            assert_eq!(x, tv.challenge_field256(dom::MOSAIC));
        }
        let table: Vec<_> = (0..tab.bits).map(|i| K(tab.bit(i) as u128)).collect();
        let value = mpoly::mle_eval256(&table, &point);
        stages.push((*code, point, value));
    }
    let rom = crate::preprocess::build_rom(&program).unwrap();
    let rom_bits = crate::memstages::rom_bit_table(&rom);
    let ram_bits =
        crate::preprocess::ram0_bit_table(&crate::preprocess::ram0_word_list(&program).unwrap());
    let mut static_claims = Vec::new();
    for bits in [&rom_bits, &ram_bits] {
        let point: Vec<_> = (0..bits.len().trailing_zeros())
            .map(|_| tp.challenge_field256(dom::MOSAIC))
            .collect();
        for &x in &point {
            assert_eq!(x, tv.challenge_field256(dom::MOSAIC));
        }
        let table: Vec<_> = bits.iter().map(|&b| K(b as u128)).collect();
        static_claims.push(vec![(point.clone(), mpoly::mle_eval256(&table, &point))]);
    }
    let rn = rom_bits.len().trailing_zeros() - 7;
    let an = ram_bits.len().trailing_zeros() - 7;
    let proof = open_total(
        prepared,
        &vs,
        &stages,
        ProgramTable {
            bits: &rom_bits,
            claims: &static_claims[0],
            params_log_len: rn,
            root: pp.vk.cm_rom,
        },
        ProgramTable {
            bits: &ram_bits,
            claims: &static_claims[1],
            params_log_len: an,
            root: pp.vk.cm_ram0,
        },
        &mut tp,
    )
    .unwrap();
    let wire = to_bytes(&proof, &geometry, rn, an).unwrap();
    assert_eq!(&wire[..32], &cm);
    assert_eq!(&wire[32..40], VERSION);
    let decoded = from_bytes(&wire, &geometry, rn, an).unwrap();
    assert_eq!(wire, to_bytes(&decoded, &geometry, rn, an).unwrap());
    assert!(total::from_bytes(&wire, sys.a_rom, sys.log_t, &[], rn, an).is_err());
    let verify = |cs: &[(u32, Vec<F256>, F256)], p: &total::TotalPcsProof, tr: &mut Transcript| {
        verify_total(
            &geometry,
            &vs,
            cs,
            ProgramClaims {
                claims: &static_claims[0],
                params_log_len: rn,
                root: pp.vk.cm_rom,
            },
            ProgramClaims {
                claims: &static_claims[1],
                params_log_len: an,
                root: pp.vk.cm_ram0,
            },
            p,
            tr,
        )
    };
    let replay = || {
        let mut tr = prefix();
        protocol3::verify_vs(sys.a_rom, sys.log_t, &seed, &vsp, &mut tr).unwrap();
        ecall_a1::verify(&mut tr, &layout, &a1p).unwrap();
        for (_, tab) in &aux {
            for _ in 0..tab.bits.trailing_zeros() {
                tr.challenge_field256(dom::MOSAIC);
            }
        }
        for c in &static_claims {
            for _ in &c[0].0 {
                tr.challenge_field256(dom::MOSAIC);
            }
        }
        tr
    };
    verify(&stages, &decoded, &mut tv).unwrap();
    assert_eq!(
        tp.challenge_field256(dom::PCS),
        tv.challenge_field256(dom::PCS)
    );
    let exact = stages
        .iter()
        .position(|c| c.0 & ecall_a1::EXACT_COMPONENT != 0)
        .unwrap();
    let mut bad = stages.clone();
    bad[exact].2 = bad[exact].2.add(F256::ONE);
    assert!(verify(&bad, &decoded, &mut replay()).is_err());
    let mut bad = stages.clone();
    bad[exact].1[0].hi = bad[exact].1[0].hi.add(K::ONE);
    assert!(verify(&bad, &decoded, &mut replay()).is_err());
    let mut bad = stages.clone();
    let full_index = (bad[exact].0 & !ecall_a1::EXACT_COMPONENT) as usize;
    let compact = geometry.full_to_direct(full_index).unwrap();
    assert_ne!(full_index, compact);
    bad[exact].0 = ecall_a1::EXACT_COMPONENT | compact as u32;
    assert!(
        verify(&bad, &decoded, &mut replay()).is_err(),
        "compact index must not be accepted as original source"
    );
    let mut bad = stages.clone();
    bad[exact].1.pop();
    assert!(verify(&bad, &decoded, &mut replay()).is_err());
    assert!(verify_reduction(
        &geometry,
        &vs[..vs.len() - 1],
        &stages,
        &decoded.witness,
        &mut replay()
    )
    .is_err());
    for index in [0, 32, 40, wire.len() / 2, wire.len() - 1] {
        let mut bad = wire.clone();
        bad[index] ^= 1;
        if let Ok(p) = from_bytes(&bad, &geometry, rn, an) {
            assert!(
                verify(&stages, &p, &mut replay()).is_err(),
                "changed proof byte {index}"
            );
        }
    }
    for len in [0, 39, wire.len() - 1] {
        assert!(from_bytes(&wire[..len], &geometry, rn, an).is_err());
    }
    let mut trailing = wire.clone();
    trailing.push(0);
    assert!(from_bytes(&trailing, &geometry, rn, an).is_err());
    println!("DIRECT_PCS_REAL_VS_A1_TOTAL_PASS full_components={} direct_components={} a1_sources={} total_arguments=1 bytes={} log_t={}",
        full.len(), geometry.selected.len(), a1p.source_values.len(), wire.len(), sys.log_t);
}
