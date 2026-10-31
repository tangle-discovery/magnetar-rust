// Real VM-derived Virtual Spartan boundary; this is not a C3 proof verifier.
fn vm_ts(
    vk: &Vk,
    input: &[u8; 32],
    output: &[u8],
    log_t: u32,
    retired: u32,
    cm: &[u8; 32],
) -> Trace {
    let mut ts = Transcript::new(C3_TRANSCRIPT);
    bind_c3_statement(&mut ts, vk, input, output, log_t, retired, cm).unwrap();
    ts.absorb_u32(dom::VSO, vk.log_rows_rom);
    ts.absorb_u32(dom::VSO, log_t);
    ts.absorb_bytes(dom::VSO, input);
    Trace {
        ts,
        e: vec![],
        old: false,
    }
}
fn vm_mode() -> bool {
    let args = std::env::args().collect::<Vec<_>>();
    if args.len() < 2 {
        return false;
    }
    let mode = &args[1];
    if mode == "vm-prove" {
        let progpath = std::path::Path::new(&args[2]);
        let dir = std::path::Path::new(&args[3]);
        fs::create_dir_all(dir).unwrap();
        let bytes = fs::read(progpath).unwrap();
        let prog = mvm::elf::load(&bytes).unwrap();
        let exp = mvm::virt::expand(&prog).unwrap();
        let mut input = [0u8; 32];
        for (i, x) in [3u64, 5, 8, 13].iter().enumerate() {
            input[i * 8..i * 8 + 8].copy_from_slice(&x.to_le_bytes());
        }
        let (records, output) = protocol3::run_guest_with_end(&prog, &exp, input, 4096).unwrap();
        let retired = records.last().unwrap().retired;
        let sys = protocol3::build_vs_with_records(&prog, &records, &input).unwrap();
        let vk = Vk {
            security_bits: 120,
            flags: 1,
            program_sha256: mhash::sha2::sha256(&bytes),
            cm_rom: [0x31; 32],
            log_rows_rom: sys.a_rom,
            cols_rom: mvm::rom::RomRow::width_bits(sys.a_rom) as u32,
            cm_ram0: [0x42; 32],
            log_words_ram: 12,
            entry_micro_pc: exp.entry_micro_pc as u32,
            machine_config_hash: protocol3::machine_constraint_hash(sys.a_rom),
        };
        // This fixed root is an already supplied commitment parameter at this library
        // boundary. PCS creation/opening is outside this independent reduction test.
        let cm = [0xc3; 32];
        let mut p = vm_ts(&vk, &input, &output, sys.log_t, retired, &cm);
        let pf = virtual_spartan_prove(&sys.dual, &sys.seg, &mut p, &sys.w_rows, &sys.x).unwrap();
        let mut v = vm_ts(&vk, &input, &output, sys.log_t, retired, &cm);
        virtual_spartan_verify(&sys.dual, &sys.seg, &mut v, &sys.x, &pf).unwrap();
        assert_eq!(p.e, v.e);
        let r = p.challenge(dom::VS_RINST, 0);
        let mut bad = pf.clone();
        edit(&mut bad.outer[0][0], r);
        assert!(virtual_spartan_verify(
            &sys.dual,
            &sys.seg,
            &mut vm_ts(&vk, &input, &output, sys.log_t, retired, &cm),
            &sys.x,
            &bad
        )
        .is_err());
        fs::write(dir.join("honest.bin"), protocol3::vs_proof_to_bytes(&pf)).unwrap();
        fs::write(dir.join("adaptive.bin"), protocol3::vs_proof_to_bytes(&bad)).unwrap();
        for (name, b) in [
            ("vk.bin", vk.to_bytes()),
            ("input.bin", input.to_vec()),
            ("output.bin", output.clone()),
            ("cm-g.bin", cm.to_vec()),
        ] {
            fs::write(dir.join(name), b).unwrap();
        }
        fs::write(
            dir.join("header.bin"),
            [sys.log_t.to_le_bytes(), retired.to_le_bytes()].concat(),
        )
        .unwrap();
        fs::write(dir.join("challenge.txt"), fv(r)).unwrap();
        println!(
            "VM_REDUCTION_FRESH_HONEST_ACCEPT T={} retired={} bytes={} current_r={}",
            1u64 << sys.log_t,
            retired,
            protocol3::vs_proof_to_bytes(&pf).len(),
            fv(r)
        );
        return true;
    }
    if mode == "vm-verify" {
        let dir = std::path::Path::new(&args[2]);
        let file = &args[3];
        let vk = Vk::from_bytes(&fs::read(dir.join("vk.bin")).unwrap()).unwrap();
        let input: [u8; 32] = fs::read(dir.join("input.bin")).unwrap().try_into().unwrap();
        let output = fs::read(dir.join("output.bin")).unwrap();
        let cm = fs::read(dir.join("cm-g.bin")).unwrap().try_into().unwrap();
        let h = fs::read(dir.join("header.bin")).unwrap();
        let lt = u32::from_le_bytes(h[..4].try_into().unwrap());
        let retired = u32::from_le_bytes(h[4..].try_into().unwrap());
        let pf = match protocol3::vs_proof_from_bytes(&fs::read(dir.join(file)).unwrap()) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("VM_REDUCTION_REJECT parse {e}");
                std::process::exit(2)
            }
        };
        let (dual, seg, wvars) = protocol3::build_dual_relation(vk.log_rows_rom, lt).unwrap();
        let mut x = vec![K::ZERO; wvars as usize - 1];
        for i in 0..256 {
            x[i] = K(((input[i / 8] >> (i % 8)) & 1) as u128);
        }
        let mut ts = vm_ts(&vk, &input, &output, lt, retired, &cm);
        let now = std::time::Instant::now();
        let result = virtual_spartan_verify(&dual, &seg, &mut ts, &x, &pf);
        let ms = now.elapsed().as_secs_f64() * 1e3;
        match result {
            Ok(_) => {
                println!("VM_REDUCTION_ACCEPT compute_ms={ms:.6}");
                if args.len() > 4 && args[4] == "warm" {
                    for i in 0..6 {
                        let mut ts = vm_ts(&vk, &input, &output, lt, retired, &cm);
                        let start = std::time::Instant::now();
                        virtual_spartan_verify(&dual, &seg, &mut ts, &x, &pf).unwrap();
                        println!(
                            "VM_REDUCTION_WARM {i} {:.6}",
                            start.elapsed().as_secs_f64() * 1e3
                        );
                    }
                }
            }
            Err(e) => {
                eprintln!("VM_REDUCTION_REJECT {e:?}");
                std::process::exit(2)
            }
        }
        return true;
    }
    panic!("unknown mode");
}
