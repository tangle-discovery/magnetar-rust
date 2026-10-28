//! stage-bench — timing breakdown of the Construction 3 stages that RUN
//! TODAY (core lead; part of the metrics harness surface).
//!
//! Measures, per guest and per trace length, the wall time of:
//!   build_vs   — micro-execution + marith trace + dual R1CS build
//!   prove_vs   — Virtual Spartan (F256 challenges) + claim extraction
//!   prove_tape — TwistTape stage (output binding)
//!   prove_shout— BinaryShout fetch/one-hot stage
//! The MosaicPCS stage is NOT measured end-to-end here: it is blocked at
//! the documented claim_to_k seam until the pcs F256 sweep lands
//! (mprove/src/pcs.rs). When it lands, extend this bench with prove_pcs.
//!
//! Run: stage-bench <elf> [log2_cycles ...]   (defaults: 12 13 14 15 16)

use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: stage-bench <elf> [log2_cycles ...]");
        std::process::exit(2);
    }
    let bytes = std::fs::read(&args[1]).expect("read elf");
    let logs: Vec<u32> = args[2..].iter().map(|s| s.parse().expect("log2")).collect();
    let logs = if logs.is_empty() {
        vec![12, 13, 14, 15, 16]
    } else {
        logs
    };
    let input = [0u8; 32];
    let prog = mvm::elf::load(&bytes).expect("load elf");
    let exp = mvm::virt::expand(&prog).expect("expand");
    // [RS-3] shout-only mode: skip prove_vs/prove_tape (their outputs are
    // unused by the shout stage) so interleaved shout A/Bs fit in one
    // gate request at scale shapes (metrics-harness knob; no protocol
    // surface changes).
    let shout_only = std::env::var("MAGNETAR_SB_SHOUT_ONLY").is_ok();

    println!("stage\tguest\tlog2_T\tms\tretired");
    for log in logs {
        let budget = 1u64 << log;
        let t0 = Instant::now();
        let sys = match mprove::protocol3::build_vs(&prog, &input, budget) {
            Ok(s) => s,
            Err(e) => {
                println!("build_vs\t{}\t{}\tERR\t{}", args[1], log, e);
                continue;
            }
        };
        let t1 = Instant::now();
        let t2 = if shout_only {
            t1
        } else {
            let mut ts = mhash::transcript::Transcript::new("stage-bench");
            let (_vs_proof, _) = match mprove::protocol3::prove_vs(&sys, &input, &mut ts) {
                Ok(p) => p,
                Err(e) => {
                    println!("prove_vs\t{}\t{}\tERR\t{}", args[1], log, e);
                    continue;
                }
            };
            Instant::now()
        };
        let layout = marith::layout::Layout::new(sys.a_rom, 30, sys.log_t);
        let t3 = if shout_only {
            t2
        } else {
            // [repr stage 2] the tape stage retired; the OWT replaces it.
            let mut records: Vec<mvm::micro::StepRecord> = Vec::new();
            let out = match mvm::micro::run_micro_with(&prog, &exp, input, budget, &mut |r| {
                records.push(r.clone())
            }) {
                Ok(mvm::micro::MicroEnd::Halted { output, .. }) => output,
                _ => Vec::new(),
            };
            let mut w_mem = mprove::memwire::build_mem_witness(&records, sys.log_t);
            let h = records.last().map(|r| r.hold_out).unwrap_or(0);
            // [repr stage 2v3] the OWT runs over the emit trace rows.
            let t_rows = 1usize << sys.log_t;
            let mut emit3 = vec![0u8; t_rows];
            let mut kbits = vec![0u8; t_rows * mprove::memstages_stages::K_BITS];
            let mut old = vec![0u64; t_rows];
            let mut src = vec![0u64; t_rows];
            for (j, rec) in records.iter().enumerate().take(t_rows) {
                if rec.row.class == mvm::rom::class_lane::ECALL && rec.ecall_kind == 3 {
                    emit3[j] = 1;
                    for i in 0..mprove::memstages_stages::K_BITS {
                        kbits[j * mprove::memstages_stages::K_BITS + i] =
                            ((rec.ram_wa >> (mprove::memstages_stages::K_BIT0 as u32 + i as u32)) & 1)
                                as u8;
                    }
                    old[j] = rec.store_copy.0;
                    src[j] = rec.store_copy.1;
                }
            }
            let owt_wit = mprove::memstages_stages::OwtWitness {
                emit3: &emit3,
                kbits: &kbits,
                old: &old,
                src: &src,
            };
            let mut ts2 = mhash::transcript::Transcript::new("stage-bench");
            let _ = mprove::memstages_stages::owt_stage_prove(
                &mut ts2,
                &owt_wit,
                &out,
                sys.log_t,
                h,
            );
            drop(w_mem);
            Instant::now()
        };
        let pc_spec = layout
            .segs
            .iter()
            .find(|s| s.id == marith::layout::SegId::Pc)
            .cloned()
            .unwrap();
        let fetch_spec = layout
            .segs
            .iter()
            .find(|s| s.id == marith::layout::SegId::Fetch)
            .cloned()
            .unwrap();
        let (fb, pcb) = mprove::memstages::shout_witness_bits(
            &sys.w_rows,
            sys.a_rom,
            sys.log_t,
            pc_spec.base as usize,
            fetch_spec.base as usize,
        );
        let ohf_sup = mprove::memstages::build_ohf_support(&pcb, sys.a_rom, sys.log_t);
        let rom = mvm::rom::Rom::build(&exp);
        let rom_bits = mprove::memstages::rom_bit_table(&rom);
        let width = mvm::rom::RomRow::width_bits(sys.a_rom) as u32;
        let st = mprove::memstages::ShoutStage::new(sys.log_t, sys.a_rom, width);
        let mut ts3 = mhash::transcript::Transcript::new("stage-bench");
        let (_shout_proof, _sc, _rc) = mprove::memstages::prove_shout(
            &st,
            &fb,
            &pcb,
            &ohf_sup,
            &rom_bits,
            marith::layout::SegId::Fetch.code(),
            fetch_spec.alloc.trailing_zeros() as usize,
            marith::layout::SegId::Pc.code(),
            pc_spec.alloc.trailing_zeros() as usize,
            &mut ts3,
        )
        .expect("prove_shout");
        let t4 = Instant::now();
        let t = 1u64 << sys.log_t;
        println!(
            "build_vs\t{}\t{}\t{}\t{}",
            args[1],
            log,
            (t1 - t0).as_millis(),
            t
        );
        println!(
            "prove_vs\t{}\t{}\t{}\t{}",
            args[1],
            log,
            (t2 - t1).as_millis(),
            t
        );
        println!(
            "prove_tape\t{}\t{}\t{}\t{}",
            args[1],
            log,
            (t3 - t2).as_millis(),
            t
        );
        println!(
            "prove_shout\t{}\t{}\t{}\t{}",
            args[1],
            log,
            (t4 - t3).as_millis(),
            t
        );
    }
}
