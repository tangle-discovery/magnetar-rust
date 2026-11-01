//! Real VS -> RouterShift -> batched register Twist -> address reductions.
//! Direct residuals and root's A1 full-layout claims share ONE early PCS.
//! RAM/bytecode are checked here as exact source oracles, not claimed
//! to be a complete Construction 3 proof or an activation of its CLI.
use marith::layout::{Layout, SegId};
use mfield::{tower256::F256 as F, K};
use mhash::{dom, Transcript};
use mpoly::{PolyId, VirtualClaim};
use mprove::{
    ecall_a1, memwire256 as tw, protocol3,
    virtual_consumer::{owner, Inventory, Owner},
    virtual_layout::DirectLayout,
    virtual_registers, virtual_shift, virtual_state,
};

fn unit(index: usize, n: usize) -> Vec<F> {
    (0..n)
        .map(|b| if index >> b & 1 == 0 { F::ZERO } else { F::ONE })
        .collect()
}
fn source(witness: &mspartan::WitnessBits, base: usize, columns: usize, n: usize) -> Vec<u8> {
    (0..columns * (1 << n))
        .map(|i| witness.bit(i / columns, base + i % columns))
        .collect()
}
fn eval_request(layout: &Layout, witness: &mspartan::WitnessBits, c: &VirtualClaim) -> F {
    let PolyId::Segment(code) = c.poly else {
        panic!("segment expected")
    };
    let seg = SegId::from_code(code).unwrap();
    let n = layout.log_t as usize;
    let bytes = source(
        witness,
        layout.col_base(seg) as usize,
        layout.alloc_width(seg) as usize,
        n,
    );
    let point = [&c.point[n..], &c.point[..n]].concat();
    mpoly::mle_eval256(
        &bytes.iter().map(|&b| K(b as u128)).collect::<Vec<_>>(),
        &point,
    )
}
fn program() -> mvm::elf::Program {
    fn addi(rd: u32, rs: u32, imm: u32) -> u32 {
        (imm << 20) | (rs << 15) | (rd << 7) | 0x13
    }
    // Nonzero shifts plus a real sparse high-address read, mutable low
    // address write/read and x11/ECALL. LUI+SLLI constructs a positive
    // 64-bit 0x80002000, without sign-extension/address-wrap assumptions.
    let words = [
        addi(1, 0, 37),
        (3 << 20) | (1 << 15) | (1 << 12) | (2 << 7) | 0x13,
        (2 << 20) | (2 << 15) | (5 << 12) | (10 << 7) | 0x13,
        (0x40001 << 12) | (5 << 7) | 0x37,
        (1 << 20) | (5 << 15) | (1 << 12) | (5 << 7) | 0x13,
        (5 << 15) | (3 << 12) | (6 << 7) | 0x03,
        (2 << 12) | (5 << 7) | 0x37,
        (6 << 20) | (10 << 15) | (4 << 12) | (10 << 7) | 0x33,
        (10 << 20) | (5 << 15) | (3 << 12) | 0x23,
        (5 << 15) | (3 << 12) | (10 << 7) | 0x03,
        addi(11, 0, 8),
        addi(17, 0, 3),
        0x73,
        addi(10, 0, 0),
        addi(17, 0, 93),
        0x73,
    ];
    let code = words.into_iter().flat_map(u32::to_le_bytes).collect();
    let elf = mvm::elf::testutil::build_test_elf(
        0x1000,
        &[
            (0x1000, mvm::elf::PF_R | mvm::elf::PF_X, code),
            (
                0x8000_2000,
                mvm::elf::PF_R | mvm::elf::PF_W,
                0x9182_7364_abcd_ef01u64.to_le_bytes().to_vec(),
            ),
        ],
    );
    mvm::elf::load(&elf).unwrap()
}

#[test]
fn actual_shift_register_address_and_a1_residuals_share_one_direct_only_pcs() {
    let program = program();
    let expanded = mvm::virt::expand(&program).unwrap();
    let input = [7; 32];
    let records = protocol3::run_guest(&program, &expanded, input, 128).unwrap();
    let system = protocol3::build_vs_with_records(&program, &records, &input).unwrap();
    let layout = Layout::new(system.a_rom, 30, system.log_t);
    let n = system.log_t as usize;
    let regs = tw::build_mem_witness(&records, system.log_t).regs;
    let params = tw::TwistStageParams {
        a: 6,
        d: 2,
        n,
        p: 2,
        log_words: 0,
        regs: true,
        inc_code: tw::AUX_INC_REGS,
        prior_row_low: false,
    };
    let aux = tw::build_twist_aux(&regs, &params);
    let extras: Vec<_> = aux
        .iter()
        .map(|(code, table)| (*code, table.bits.trailing_zeros() as usize))
        .collect();
    let direct = DirectLayout::new(&layout, &extras).unwrap();
    let cubes = layout.seg_subcubes();
    let mut tables = Vec::new();
    for (i, cube) in cubes.iter().enumerate() {
        if direct.full_to_direct()[i].is_some() {
            tables.push(source(
                &system.w_rows,
                cube.start as usize,
                1 << cube.log_len,
                n,
            ));
        }
    }
    tables.extend(
        aux.iter()
            .map(|(_, t)| (0..t.bits).map(|i| t.bit(i) as u8).collect::<Vec<_>>()),
    );
    let g = mpcs::mosaic::build_g(
        &direct.mosaic,
        &tables.iter().map(Vec::as_slice).collect::<Vec<_>>(),
    );
    let packed = mpcs::ringswitch::pack_bits(&g);
    let pcs_params = mpcs::params::params_for_log_len(direct.mosaic.l() as u32 - 7);
    let (cm, _) = mpcs::commit::commit(&packed, &pcs_params);
    // Source commitment is fixed before VS or any consumer challenge.
    let begin = || {
        let mut ts = Transcript::new("virtual-owner-chain-real-pcs-v1");
        ts.absorb_bytes(dom::PROOF_INIT, &program.sha256);
        ts.absorb_bytes(dom::PROOF_INIT, &input);
        ts.absorb_bytes(dom::PCS, &cm);
        ts
    };
    let mut tp = begin();
    let (vs, vs_claims) = protocol3::prove_vs(&system, &input, &mut tp).unwrap();
    let mut pi = Inventory::from_vs(system.a_rom, system.log_t, &vs_claims).unwrap();
    let shift = virtual_shift::prove(&mut tp, &layout, &mut pi, &system.w_rows).unwrap();
    let reg = virtual_registers::prove(&mut tp, &layout, &mut pi, &system.w_rows, &regs).unwrap();
    let state = virtual_state::prove_inventory(
        &mut tp,
        &layout,
        expanded.entry_micro_pc,
        &mut pi,
        &system.w_rows,
    )
    .unwrap();
    let a1_base = layout.col_base(SegId::Alu) as usize + marith::visa::alu_bits::EC_A1 as usize;
    let a1_words: Vec<_> = (0..1 << n)
        .map(|j| {
            (0..64).fold(0u64, |v, b| {
                v | ((system.w_rows.bit(j, a1_base + b) as u64) << b)
            })
        })
        .collect();
    let (a1, a1_claims) = ecall_a1::prove(&mut tp, &layout, &a1_words, &regs).unwrap();
    for c in a1_claims {
        pi.add_stage((c.code, c.point, c.value)).unwrap();
    }
    let mut tv = begin();
    let verified = protocol3::verify_vs(system.a_rom, system.log_t, &input, &vs, &mut tv).unwrap();
    let mut vi = Inventory::from_vs(system.a_rom, system.log_t, &verified).unwrap();
    virtual_shift::verify(&mut tv, &layout, &mut vi, &shift).unwrap();
    virtual_registers::verify(&mut tv, &layout, &mut vi, &reg).unwrap();
    virtual_state::verify_inventory(&mut tv, &layout, expanded.entry_micro_pc, &mut vi, &state)
        .unwrap();
    for c in ecall_a1::verify(&mut tv, &layout, &a1).unwrap() {
        vi.add_stage((c.code, c.point, c.value)).unwrap();
    }
    assert_eq!(pi.direct_stage, vi.direct_stage);
    // Every remaining request is retained, inspected and independently
    // evaluated, including all 32 Router selector and all register-index
    // requests. This explicit oracle boundary is not a missing-owner proof.
    let mut outstanding = 0;
    for own in [Owner::Ram, Owner::Bytecode] {
        let (pc, pq) = pi.take(own).unwrap();
        let (vc, vq) = vi.take(own).unwrap();
        assert_eq!(pc.len(), vc.len());
        assert_eq!(pq.len(), vq.len());
        for (p, v) in pq.iter().zip(&vq) {
            assert_eq!((p.poly, &p.point, p.value), (v.poly, &v.point, v.value));
        }
        for q in &vq {
            assert_eq!(eval_request(&layout, &system.w_rows, q), q.value);
        }
        outstanding += vq.len();
        if own == Owner::Bytecode {
            assert!(
                vq.len() >= 35,
                "all selector and address-bit producers retained"
            );
        }
    }
    assert!(outstanding > 0);
    let pclaims = pi.finish_exact().unwrap();
    let vclaims = vi.finish_exact().unwrap();
    assert_eq!(pclaims, vclaims);
    let claims: Vec<_> = vclaims.iter().map(|c| direct.map(c).unwrap()).collect();
    for (i, p, v) in &claims {
        assert_eq!(
            mpoly::mle_eval256(
                &tables[*i].iter().map(|&b| K(b as u128)).collect::<Vec<_>>(),
                p
            ),
            *v
        );
        assert!(owner(
            cubes
                .iter()
                .enumerate()
                .find(|(old, _)| direct.full_to_direct()[*old] == Some(*i))
                .map(|(_, c)| c.id.unwrap())
                .unwrap_or(SegId::IncState)
        )
        .unwrap()
        .is_none());
    }
    let batch = mpcs::mosaic::prove_batch(&mut tp, &direct.mosaic, &g, &claims);
    let (rs, r, v) =
        mpcs::ringswitch::prove_ringswitch_with_eval(&mut tp, &g, &batch.r_G, batch.v_G);
    let mut prover = mpcs::evalarg::LigeritoProver::new(pcs_params.clone(), packed);
    let lig = prover.open(&mut tp, &r, v);
    let derived = mpcs::mosaic::verify_batch(
        &mut tv,
        &direct.mosaic,
        &claims,
        &batch.round_msgs,
        batch.v_G,
    )
    .unwrap();
    assert_eq!(derived, batch.r_G);
    let (rv, vv) = mpcs::ringswitch::check_ringswitch(&mut tv, &derived, batch.v_G, &rs).unwrap();
    assert_eq!((r, v), (rv.clone(), vv));
    assert!(mpcs::evalarg::verify(
        &pcs_params,
        &cm,
        &rv,
        vv,
        &lig,
        &mut tv
    ));
    assert_eq!(tp.challenge_field256(99), tv.challenge_field256(99));
    assert!(
        direct
            .full_to_direct()
            .iter()
            .filter(|i| i.is_some())
            .count()
            < cubes.len()
    );
    eprintln!("OWNER_CHAIN actual_vs=PASS shift=PASS register_batch_twist_address=PASS a1_exact_remap=PASS early_direct_only_pcs=PASS outstanding_owner_oracle_requests={outstanding}");

    // A changed incoming VS register request cannot keep the same chain.
    let mut wrong = verified.clone();
    let q = wrong
        .iter_mut()
        .find(|q| q.poly == PolyId::Segment(SegId::Rs1v.code()))
        .unwrap();
    q.value = q.value + F::ONE;
    let mut ts = begin();
    protocol3::verify_vs(system.a_rom, system.log_t, &input, &vs, &mut ts).unwrap();
    let mut inv = Inventory::from_vs(system.a_rom, system.log_t, &wrong).unwrap();
    virtual_shift::verify(&mut ts, &layout, &mut inv, &shift).unwrap();
    assert!(virtual_registers::verify(&mut ts, &layout, &mut inv, &reg).is_err());
}

#[test]
fn exact_component_mapping_rejects_virtual_unknown_ambiguous_or_wrong_local_dimensions() {
    let layout = Layout::new(6, 30, 3);
    let direct = DirectLayout::new(&layout, &[]).unwrap();
    let cubes = layout.seg_subcubes();
    let mut counts = std::collections::BTreeMap::new();
    for (i, cube) in cubes.iter().enumerate() {
        let point = unit(0, cube.log_len as usize + 3);
        let claim = (ecall_a1::EXACT_COMPONENT | i as u32, point.clone(), F::ONE);
        if owner(cube.id.unwrap()).unwrap().is_some() {
            assert!(direct.map(&claim).is_err());
            continue;
        }
        let (mapped, local, value) = direct.map(&claim).unwrap();
        assert_eq!(Some(mapped), direct.full_to_direct()[i]);
        assert_eq!(local, point);
        assert_eq!(value, F::ONE);
        let mut bad = claim.clone();
        bad.1.pop();
        assert!(direct.map(&bad).is_err());
        *counts
            .entry((cube.id.unwrap().code(), point.len()))
            .or_insert(0usize) += 1;
    }
    for ((code, len), count) in counts {
        if count > 1 {
            assert!(direct.map(&(code, unit(0, len), F::ZERO)).is_err());
        }
    }
    assert!(direct
        .map(&(
            ecall_a1::EXACT_COMPONENT | cubes.len() as u32,
            vec![],
            F::ZERO
        ))
        .is_err());
    assert!(DirectLayout::new(&layout, &[(100, 9), (100, 9)]).is_err());
    // C3's synthetic tape scan shares RAM auxiliary codes at different
    // dimensions. Preserve both verifier-owned components; only an exact
    // duplicate (code,dimension) is ambiguous.
    let scan = DirectLayout::new(&layout, &[(100, 9), (100, 10)]).unwrap();
    let short = scan.map(&(100, unit(0, 9), F::ZERO)).unwrap().0;
    let long = scan.map(&(100, unit(0, 10), F::ZERO)).unwrap().0;
    assert_ne!(short, long);
    assert!(DirectLayout::new(&layout, &[(ecall_a1::EXACT_COMPONENT, 9)]).is_err());
}

/// All virtual owners, the unchanged A1 argument and three source roots
/// meet in ONE canonical total PCS. The verifier closure receives roots,
/// public geometry, input and proof; it never consults the witness or ROM.
#[test]
fn complete_actual_vs_owner_graph_uses_one_total_pcs_without_source_oracles() {
    use mpcs::evalarg::total as joint;
    use mprove::{
        memstages, pcs::total as static_pcs, ram_init::SparseRam0, virtual_owners as owners,
    };
    let program = program();
    let expanded = mvm::virt::expand(&program).unwrap();
    let input = [7; 32];
    let records = protocol3::run_guest(&program, &expanded, input, 128).unwrap();
    let system = protocol3::build_vs_with_records(&program, &records, &input).unwrap();
    let layout = Layout::new(system.a_rom, 30, system.log_t);
    let n = system.log_t as usize;
    let memory = tw::build_mem_witness(&records, system.log_t);
    let initial = SparseRam0::from_program(&program).unwrap();
    assert_eq!(initial.entries, vec![(0x1000_0400, 0x9182_7364_abcd_ef01)]);
    assert!(memory.ram.read_addrs[0].contains(&0x1000_0400));
    assert!(memory.ram.write_addrs.contains(&0x400));
    assert!(memory.ram.incs.iter().any(|&v| v != 0));
    let output: Vec<_> = records
        .iter()
        .filter(|r| r.tape_len > 0)
        .flat_map(|r| r.tape_val.to_le_bytes()[..r.tape_len as usize].to_vec())
        .collect();
    assert_eq!(output, (0x9182_7364_abcd_ef01u64 ^ 74).to_le_bytes());
    let params = owners::Params {
        a_rom: system.a_rom,
        log_t: system.log_t,
        log_slots: initial.log_slots(),
        entry_micro_pc: expanded.entry_micro_pc,
    };
    let mut aux = tw::build_twist_aux(&memory.regs, &virtual_registers::params(&layout));
    aux.extend(tw::build_twist_aux(
        &memory.ram,
        &mprove::virtual_ram::params(&layout, initial.log_slots()),
    ));
    let mut support: Vec<_> = (0..1usize << n)
        .map(|j| {
            let pc = (0..system.a_rom as usize).fold(0usize, |v, b| {
                v | ((system
                    .w_rows
                    .bit(j, layout.col_base(SegId::Pc) as usize + b)
                    as usize)
                    << b)
            });
            (j | (pc << n)) as u64
        })
        .collect();
    support.sort_unstable();
    let mut ohf = msumcheck::BitTab::zeroed(1usize << (n + system.a_rom as usize));
    for &i in &support {
        ohf.set_bit(i as usize);
    }
    aux.push((memstages::AUX_OHF, ohf));
    let extras: Vec<_> = aux
        .iter()
        .map(|(code, t)| (*code, t.bits.trailing_zeros() as usize))
        .collect();
    let direct = DirectLayout::new(&layout, &extras).unwrap();
    let cubes = layout.seg_subcubes();
    let mut tables = Vec::new();
    for (i, cube) in cubes.iter().enumerate() {
        if direct.full_to_direct()[i].is_some() {
            tables.push(source(
                &system.w_rows,
                cube.start as usize,
                1 << cube.log_len,
                n,
            ));
        }
    }
    tables.extend(
        aux.iter()
            .map(|(_, t)| (0..t.bits).map(|i| t.bit(i) as u8).collect::<Vec<_>>()),
    );
    let g = mpcs::mosaic::build_g(
        &direct.mosaic,
        &tables.iter().map(Vec::as_slice).collect::<Vec<_>>(),
    );
    let packed = mpcs::ringswitch::pack_bits(&g);
    let pcs_params = mpcs::params::params_for_log_len(direct.mosaic.l() as u32 - 7);
    let (cm, matrix) = mpcs::commit::commit(&packed, &pcs_params);
    let rom = mvm::rom::Rom::build(&expanded);
    let rom_bits = memstages::rom_bit_table(&rom);
    let ram_bits = initial.bit_table();
    let rom_log = rom_bits.len().trailing_zeros() - 7;
    let ram_log = initial.log_slots() as u32;
    let rom_root = mpcs::commit::commit(
        &mpcs::ringswitch::pack_bits(&rom_bits),
        &mpcs::params::params_for_log_len_lagrange(rom_log),
    )
    .0;
    let ram_root = mpcs::commit::commit(
        &mpcs::ringswitch::pack_bits(&ram_bits),
        &mpcs::params::params_for_log_len_lagrange(ram_log),
    )
    .0;
    let roots = [cm, rom_root, ram_root];
    let begin = |roots: &[[u8; 32]; 3]| {
        let mut ts = Transcript::new("virtual-complete-owner-graph-total-pcs-v1");
        ts.absorb_bytes(dom::PROOF_INIT, &program.sha256);
        ts.absorb_bytes(dom::PROOF_INIT, &input);
        for r in roots {
            ts.absorb_bytes(dom::PCS, r);
        }
        ts
    };
    let bind = |ts: &mut Transcript, claims: &[(usize, Vec<F>, F)]| {
        msumcheck::absorb_frame(
            ts,
            dom::MOSAIC,
            b"virtual-complete-owner-direct-claims-v1",
            &[claims.len() as u64],
            0,
            &[],
        );
        for (j, (id, p, v)) in claims.iter().enumerate() {
            let mut fields = p.clone();
            fields.push(*v);
            msumcheck::absorb_frame(
                ts,
                dom::MOSAIC,
                b"virtual-complete-owner-direct-claim-v1",
                &[*id as u64, p.len() as u64],
                j as u64,
                &fields,
            );
        }
    };
    let mut tp = begin(&roots);
    let (vs, vs_claims) = protocol3::prove_vs(&system, &input, &mut tp).unwrap();
    assert!(vs_claims.iter().all(|c| !c.point.is_empty()));
    let (proof, mut residual) = owners::prove(
        &mut tp,
        params,
        &vs_claims,
        owners::Witness {
            bits: &system.w_rows,
            regs: &memory.regs,
            ram: &memory.ram,
            initial: &initial,
            ohf: &support,
            rom: &rom_bits,
        },
    )
    .unwrap();
    let owner_bytes = proof.to_bytes();
    let proof = owners::Proof::from_bytes(&owner_bytes, params).unwrap();
    assert_eq!(proof.to_bytes(), owner_bytes);
    let a1_base = layout.col_base(SegId::Alu) as usize + marith::visa::alu_bits::EC_A1 as usize;
    let a1_words: Vec<_> = (0..1 << n)
        .map(|j| {
            (0..64).fold(0u64, |v, b| {
                v | ((system.w_rows.bit(j, a1_base + b) as u64) << b)
            })
        })
        .collect();
    let (a1, a1_claims) = ecall_a1::prove(&mut tp, &layout, &a1_words, &memory.regs).unwrap();
    residual
        .direct
        .extend(a1_claims.into_iter().map(|c| (c.code, c.point, c.value)));
    let claims: Vec<_> = residual
        .direct
        .iter()
        .map(|c| direct.map(c).unwrap())
        .collect();
    for (i, p, v) in &claims {
        assert_eq!(
            mpoly::mle_eval256(
                &tables[*i].iter().map(|&b| K(b as u128)).collect::<Vec<_>>(),
                p
            ),
            *v
        );
    }
    bind(&mut tp, &claims);
    let batch = mpcs::mosaic::prove_batch_packed(&mut tp, &direct.mosaic, &packed, &claims);
    let (rs, p, v) = mpcs::ringswitch::prove_ringswitch_with_eval_packed(
        &mut tp, &packed, &batch.r_G, batch.v_G,
    );
    let wi = joint::ProverInput {
        statement: joint::Statement {
            label: static_pcs::WITNESS,
            params: pcs_params.clone(),
            root: cm,
            point: p,
            value: v,
        },
        table: packed,
        matrix,
    };
    let (rom_proof, ri) = static_pcs::reduce_program_table(
        static_pcs::ROM,
        static_pcs::ProgramTable {
            bits: &rom_bits,
            claims: &residual.rom,
            params_log_len: rom_log,
            root: rom_root,
        },
        &mut tp,
    )
    .unwrap();
    let (ram_proof, ai) = static_pcs::reduce_program_table(
        static_pcs::RAM0,
        static_pcs::ProgramTable {
            bits: &ram_bits,
            claims: &residual.initial,
            params_log_len: ram_log,
            root: ram_root,
        },
        &mut tp,
    )
    .unwrap();
    let total = joint::open(vec![wi, ri, ai], &mut tp).unwrap();
    assert_eq!(total.top.len(), 3);
    let check = |vs: &mspartan::VirtualProof,
                 proof: &owners::Proof,
                 a1: &ecall_a1::A1Proof,
                 roots: &[[u8; 32]; 3],
                 total: &joint::TotalProof|
     -> Result<(), String> {
        let mut tv = begin(roots);
        let verified = protocol3::verify_vs(params.a_rom, params.log_t, &input, vs, &mut tv)?;
        let mut residual = owners::verify(&mut tv, params, &verified, proof)?;
        residual.direct.extend(
            ecall_a1::verify(&mut tv, &layout, a1)?
                .into_iter()
                .map(|c| (c.code, c.point, c.value)),
        );
        let claims = residual
            .direct
            .iter()
            .map(|c| direct.map(c))
            .collect::<Result<Vec<_>, _>>()?;
        bind(&mut tv, &claims);
        let derived = mpcs::mosaic::verify_batch(
            &mut tv,
            &direct.mosaic,
            &claims,
            &batch.round_msgs,
            batch.v_G,
        )?;
        if derived != batch.r_G {
            return Err("complete owner batch point echo".into());
        }
        let (point, value) = mpcs::ringswitch::check_ringswitch(&mut tv, &derived, batch.v_G, &rs)?;
        let w = joint::Statement {
            label: static_pcs::WITNESS,
            params: pcs_params.clone(),
            root: roots[0],
            point,
            value,
        };
        let r = static_pcs::verify_program_table(
            static_pcs::ROM,
            static_pcs::ProgramClaims {
                claims: &residual.rom,
                params_log_len: rom_log,
                root: roots[1],
            },
            &rom_proof,
            &mut tv,
        )?;
        let a = static_pcs::verify_program_table(
            static_pcs::RAM0,
            static_pcs::ProgramClaims {
                claims: &residual.initial,
                params_log_len: ram_log,
                root: roots[2],
            },
            &ram_proof,
            &mut tv,
        )?;
        if !joint::verify(&[w, r, a], total, &mut tv) {
            return Err("complete owner total PCS".into());
        }
        Ok(())
    };
    check(&vs, &proof, &a1, &roots, &total).unwrap();
    let mut mutations = 0;
    for i in 0..3 {
        let mut bad = roots;
        bad[i][0] ^= 1;
        assert!(check(&vs, &proof, &a1, &bad, &total).is_err());
        mutations += 1;
    }
    let mut bad = total.clone();
    bad.terminal_value = bad.terminal_value + F::ONE;
    assert!(check(&vs, &proof, &a1, &roots, &bad).is_err());
    mutations += 1;
    let mut bad = total.clone();
    bad.top[0].rows[0][0].0 ^= 1;
    assert!(check(&vs, &proof, &a1, &roots, &bad).is_err());
    mutations += 1;
    // Every requested batch terminal and every state-prefix message is live.
    for regs in [true, false] {
        let values = if regs {
            &proof.registers.batch.values
        } else {
            &proof.ram.batch.values
        };
        for i in 0..values.len() {
            let mut bad = proof.clone();
            let p = if regs {
                &mut bad.registers
            } else {
                &mut bad.ram
            };
            p.batch.values[i] = p.batch.values[i] + F::ONE;
            assert!(check(&vs, &bad, &a1, &roots, &total).is_err());
            mutations += 1;
        }
    }
    for (j, state) in proof.state.iter().enumerate() {
        for i in 0..state.rounds.len() * 3 + 1 {
            let mut bad = proof.clone();
            if i == state.rounds.len() * 3 {
                bad.state[j].increment_value = bad.state[j].increment_value + F::ONE;
            } else {
                bad.state[j].rounds[i / 3][i % 3] = bad.state[j].rounds[i / 3][i % 3] + F::ONE;
            }
            assert!(check(&vs, &bad, &a1, &roots, &total).is_err());
            mutations += 1;
        }
    }
    let mut bad = proof.clone();
    bad.state.pop();
    assert!(check(&vs, &bad, &a1, &roots, &total).is_err());
    mutations += 1;
    let mut bad = proof.clone();
    bad.ram.write_address = None;
    assert!(check(&vs, &bad, &a1, &roots, &total).is_err());
    mutations += 1;
    let mut bad = proof.clone();
    bad.registers.memory.addresses.pop();
    assert!(check(&vs, &bad, &a1, &roots, &total).is_err());
    mutations += 1;
    let mut bad = proof.clone();
    bad.ram.memory.initial[0].finals[0] = bad.ram.memory.initial[0].finals[0] + F::ONE;
    assert!(check(&vs, &bad, &a1, &roots, &total).is_err());
    mutations += 1;
    let mut bad = proof.clone();
    bad.bytecode.rom_consumer.finals[0] = bad.bytecode.rom_consumer.finals[0] + F::ONE;
    assert!(check(&vs, &bad, &a1, &roots, &total).is_err());
    mutations += 1;
    let mut bad = vs.clone();
    bad.v_seg[0] = bad.v_seg[0] + F::ONE;
    assert!(check(&bad, &proof, &a1, &roots, &total).is_err());
    mutations += 1;
    for i in (0..owner_bytes.len()).step_by(32) {
        let mut bad = owner_bytes.clone();
        bad[i] ^= 1;
        if let Ok(bad) = owners::Proof::from_bytes(&bad, params) {
            assert!(
                check(&vs, &bad, &a1, &roots, &total).is_err(),
                "changed owner byte {i}"
            );
        }
        mutations += 1;
    }
    for n in [0, 7, owner_bytes.len() - 1] {
        assert!(owners::Proof::from_bytes(&owner_bytes[..n], params).is_err());
        mutations += 1;
    }
    let mut trailing = owner_bytes.clone();
    trailing.push(0);
    assert!(owners::Proof::from_bytes(&trailing, params).is_err());
    mutations += 1;
    if let Some(path) = std::env::var_os("MAGNETAR_OWNER_ARTIFACT_DIR") {
        let path = std::path::PathBuf::from(path);
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("owners.bin"), &owner_bytes).unwrap();
        std::fs::write(path.join("vs.bin"), protocol3::vs_proof_to_bytes(&vs)).unwrap();
        std::fs::write(path.join("a1.bin"), a1.to_bytes()).unwrap();
        let report=format!("actual_vs=PASS\nvirtual_commitments=0\nsource_oracles=0\nsource_roots=3\ntotal_pcs_proofs=1\nmodified_controls={mutations}_REJECT\nowner_bytes={}\n",owner_bytes.len());
        std::fs::write(path.join("owner-result.txt"), report).unwrap();
    }
    eprintln!("COMPLETE_OWNER_GRAPH actual_vs=PASS shift=PASS registers=PASS full_width_ram=PASS sparse_initial=PASS folded_shout=PASS state_prefix=PASS a1=UNCHANGED exact_indices=REMAPPED virtual_commitments=0 source_oracles=0 source_roots=3 total_pcs_proofs=1 ram_history=NONZERO high_read_byte=0x80002000 low_store_byte=0x2000 modified_controls={mutations}_REJECT");
}
