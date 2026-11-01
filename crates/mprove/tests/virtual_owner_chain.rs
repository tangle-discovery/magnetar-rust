//! Real VS owner graph composed with the shared packed direct PCS and
//! unchanged root RGA1/MEM4/A1 transport. No alternative component registry.
use marith::layout::{Layout, SegId};
use mfield::tower256::F256 as F;
use mhash::{dom, Transcript};
use mprove::{ecall_a1, memwire256 as tw, pcs, protocol3, virtual_registers};
use pcs::direct as direct_pcs;

fn unit(index: usize, n: usize) -> Vec<F> {
    (0..n)
        .map(|b| if index >> b & 1 == 0 { F::ZERO } else { F::ONE })
        .collect()
}
fn program() -> mvm::elf::Program {
    fn addi(rd: u32, rs: u32, imm: u32) -> u32 {
        (imm << 20) | (rs << 15) | (rd << 7) | 0x13
    }
    // Nonzero shifts plus a real sparse high-address read, mutable low
    // address write/read and x11/ECALL. LUI+SLLI constructs a positive
    // 64-bit 0x180002000; the settled modulo32 data ABI selects0x80002000.
    let words = [
        addi(1, 0, 37),
        (3 << 20) | (1 << 15) | (1 << 12) | (2 << 7) | 0x13,
        (2 << 20) | (2 << 15) | (5 << 12) | (10 << 7) | 0x13,
        (0x40001 << 12) | (5 << 7) | 0x37,
        (1 << 20) | (5 << 15) | (1 << 12) | (5 << 7) | 0x13,
        addi(7, 0, 1),
        (32 << 20) | (7 << 15) | (1 << 12) | (7 << 7) | 0x13,
        (7 << 20) | (5 << 15) | (5 << 7) | 0x33,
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
fn shared_exact_component_mapping_preserves_full_indices_and_local_points() {
    let layout = Layout::new(6, 30, 3);
    let geometry = direct_pcs::Geometry::new(6, 3, &[]).unwrap();
    let cubes = layout.seg_subcubes();
    let mut counts = std::collections::BTreeMap::new();
    for (full, cube) in cubes.iter().enumerate() {
        let point = unit(0, cube.log_len as usize + 3);
        let claim = (
            ecall_a1::EXACT_COMPONENT | full as u32,
            point.clone(),
            F::ONE,
        );
        let routed = geometry.route_stages(std::slice::from_ref(&claim));
        if let Some(compact) = geometry.full_to_direct(full) {
            let mapped = routed.unwrap();
            assert_eq!(
                mapped,
                vec![(
                    ecall_a1::EXACT_COMPONENT | compact as u32,
                    point.clone(),
                    F::ONE
                )]
            );
            let mut bad = claim;
            bad.1.pop();
            assert!(geometry.route_stages(&[bad]).is_err());
            *counts
                .entry((cube.id.unwrap().code(), point.len()))
                .or_insert(0usize) += 1;
        } else {
            assert!(routed.is_err());
        }
    }
    for ((code, n), count) in counts {
        if count > 1 {
            assert!(geometry
                .route_stages(&[(code, unit(0, n), F::ZERO)])
                .is_err());
        }
    }
    assert!(geometry
        .route_stages(&[(
            ecall_a1::EXACT_COMPONENT | cubes.len() as u32,
            vec![],
            F::ZERO
        )])
        .is_err());
    assert!(direct_pcs::Geometry::new(6, 3, &[(100, 9), (100, 9)]).is_err());
}

/// All virtual owners, the unchanged A1 argument and three source roots
/// meet in ONE canonical total PCS. The verifier closure receives roots,
/// public geometry, input and proof; it never consults the witness or ROM.
#[test]
fn complete_actual_vs_owner_graph_uses_one_total_pcs_without_source_oracles() {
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
    assert!(records.iter().any(|r| r.rs1v == 0x1_8000_2000));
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
    let prepared = direct_pcs::prepare(
        &system.w_rows,
        system.a_rom,
        system.log_t,
        aux.into_iter()
            .map(|(code, tab)| (code, pcs::ExtraTab::Packed(tab)))
            .collect(),
    )
    .unwrap();
    let geometry = prepared.geometry().clone();
    let cm = prepared.commitment();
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
    let total = direct_pcs::open_total(
        prepared,
        &residual.direct_vs,
        &residual.direct,
        static_pcs::ProgramTable {
            bits: &rom_bits,
            claims: &residual.rom,
            params_log_len: rom_log,
            root: rom_root,
        },
        static_pcs::ProgramTable {
            bits: &ram_bits,
            claims: &residual.initial,
            params_log_len: ram_log,
            root: ram_root,
        },
        &mut tp,
    )
    .unwrap();
    let pcs_bytes = direct_pcs::to_bytes(&total, &geometry, rom_log, ram_log).unwrap();
    let total = direct_pcs::from_bytes(&pcs_bytes, &geometry, rom_log, ram_log).unwrap();
    assert_eq!(total.evaluation.top.len(), 3);
    let full_mem4 = mprove::memory_construction::to_bytes(&proof.registers.memory);
    let register_section = ecall_a1::register_section_bytes(&full_mem4, &a1);
    let (raw_mem4, transport_a1) =
        ecall_a1::split_register_section(&register_section, &layout).unwrap();
    assert_eq!(raw_mem4, full_mem4.as_slice());
    assert!(raw_mem4.starts_with(b"MEM4"));
    assert_eq!(transport_a1.to_bytes(), a1.to_bytes());
    let complete = mprove::memory_construction::from_bytes(raw_mem4).unwrap();
    assert_eq!(
        complete.addresses.len(),
        proof.registers.memory.addresses.len()
    );
    assert_eq!(complete.initial.len(), proof.registers.memory.initial.len());
    // The legacy helper can wrap an inner Twist, but that transport cannot
    // pass the authoritative MEM4 decoder expected by this root mode.
    let bare = ecall_a1::register_section(&proof.registers.memory.twist, &a1);
    let (bare, _) = ecall_a1::split_register_section(&bare, &layout).unwrap();
    assert!(mprove::memory_construction::from_bytes(bare).is_err());
    let check = |vs: &mspartan::VirtualProof,
                 proof: &owners::Proof,
                 a1: &ecall_a1::A1Proof,
                 roots: &[[u8; 32]; 3],
                 total: &static_pcs::TotalPcsProof|
     -> Result<(), String> {
        let mut tv = begin(roots);
        let verified = protocol3::verify_vs(params.a_rom, params.log_t, &input, vs, &mut tv)?;
        let mut residual = owners::verify(&mut tv, params, &verified, proof)?;
        residual.direct.extend(
            ecall_a1::verify(&mut tv, &layout, a1)?
                .into_iter()
                .map(|c| (c.code, c.point, c.value)),
        );
        if total.witness.cm_g != roots[0] {
            return Err("direct witness root mismatch".into());
        }
        direct_pcs::verify_total(
            &geometry,
            &residual.direct_vs,
            &residual.direct,
            static_pcs::ProgramClaims {
                claims: &residual.rom,
                params_log_len: rom_log,
                root: roots[1],
            },
            static_pcs::ProgramClaims {
                claims: &residual.initial,
                params_log_len: ram_log,
                root: roots[2],
            },
            total,
            &mut tv,
        )?;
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
    let mut bad = direct_pcs::from_bytes(&pcs_bytes, &geometry, rom_log, ram_log).unwrap();
    bad.evaluation.terminal_value = bad.evaluation.terminal_value + F::ONE;
    assert!(check(&vs, &proof, &a1, &roots, &bad).is_err());
    mutations += 1;
    let mut bad = direct_pcs::from_bytes(&pcs_bytes, &geometry, rom_log, ram_log).unwrap();
    bad.evaluation.top[0].rows[0][0].0 ^= 1;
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
        std::fs::write(path.join("direct-total.bin"), &pcs_bytes).unwrap();
        std::fs::write(path.join("register-section.bin"), &register_section).unwrap();
        std::fs::write(path.join("vs.bin"), protocol3::vs_proof_to_bytes(&vs)).unwrap();
        std::fs::write(path.join("a1.bin"), a1.to_bytes()).unwrap();
        let report=format!("actual_vs=PASS\nvirtual_commitments=0\nsource_oracles=0\nsource_roots=3\ntotal_pcs_proofs=1\nmodified_controls={mutations}_REJECT\nowner_bytes={}\n",owner_bytes.len());
        std::fs::write(path.join("owner-result.txt"), report).unwrap();
    }
    eprintln!("COMPLETE_OWNER_GRAPH shared_geometry=PASS packed_direct_prepare=PASS root_RGA1_MEM4=PASS actual_vs=PASS shift=PASS registers=PASS full_width_ram=PASS sparse_initial=PASS folded_shout=PASS state_prefix=PASS a1=UNCHANGED exact_indices=REMAPPED virtual_commitments=0 source_oracles=0 source_roots=3 total_pcs_proofs=1 ram_history=NONZERO high_read_byte=0x80002000 low_store_byte=0x2000 modified_controls={mutations}_REJECT");
}
