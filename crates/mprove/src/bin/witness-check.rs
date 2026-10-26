//! witness-check — dev tool: run a guest, build the dual marith system, and
//! check EVERY R1CS row against the materialized witness. Prints each
//! violated constraint id + its registry name. This is the prover-side
//! debugging probe for "mosaic batch: round N sum check failed" class
//! failures: it names the exact relation the honest witness violates.
//!
//! usage: witness-check <guest.elf> <seed-hex-64> [cycles]

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: witness-check <guest.elf> <seed-hex-64> [cycles]");
        return ExitCode::from(2);
    }
    let prog = std::fs::read(&args[1]).expect("read elf");
    let seed = mprove::audit::decode_hex64(&args[2]).expect("seed hex");
    let cycles: u64 = args
        .get(3)
        .and_then(|s| s.parse().ok())
        .unwrap_or(4096);
    match run(&prog, seed, cycles) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("witness-check: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(prog: &[u8], seed: [u8; 32], cycles: u64) -> Result<(), String> {
    let elf = mvm::elf::load(prog).map_err(|e| e.to_string())?;
    let exp = mvm::virt::expand(&elf).map_err(|e| format!("expand: {e}"))?;
    let records = mprove::protocol3::run_guest(&elf, &exp, seed, cycles)?;
    // RAM model differential: the twist stage's masked-cell forward
    // simulation must agree with the engine's per-row RamR/RamWv values.
    {
        let log_t = (records.len() as u64).next_power_of_two().trailing_zeros();
        let words = mprove::preprocess::ram0_word_list(&elf)?;
        let mut cells: std::collections::HashMap<usize, u64> =
            std::collections::HashMap::new();
        for (k, &wv) in words.iter().enumerate() {
            if wv != 0 {
                cells.insert(k, wv);
            }
        }
        use mvm::rom::class_lane::*;
        let mut bad = 0;
        for (j, rec) in records.iter().enumerate() {
            let c = rec.row.class;
            let read_cell = |cells: &std::collections::HashMap<usize, u64>,
                             real: u64|
             -> u64 {
                let m = (real & !7) >> 3;
                let m = (m as usize) & ((1usize << mprove::memwire::RAM_A) - 1);
                cells.get(&m).copied().unwrap_or(0)
            };
            match c {
                LOAD => {
                    let real = rec.rs1v.wrapping_add(rec.row.imm) & 0xFFFF_FFFF;
                    let model = read_cell(&cells, real);
                    if model != rec.ram_r {
                        println!("RAMDIFF row {j} LOAD real={real:#x} engine_ram_r={:#x} model_cell={:#x}", rec.ram_r, model);
                        bad += 1;
                    }
                    // A LOAD row's write event is the default port (addr 0,
                    // inc 0): RamWv must carry cell 0's current value.
                    let cell0 = cells.get(&0).copied().unwrap_or(0);
                    if rec.ram_wv != cell0 {
                        println!("RAMDIFF row {j} LOAD off-lane ram_wv={:#x} model_cell0={:#x}", rec.ram_wv, cell0);
                        bad += 1;
                    }
                }
                STORE => {
                    let real = rec.ram_wa as u64;
                    let model_old = read_cell(&cells, real);
                    if model_old != rec.store_copy.0 {
                        println!("RAMDIFF row {j} STORE real={real:#x} engine_old={:#x} model_old={:#x}", rec.store_copy.0, model_old);
                        bad += 1;
                    }
                    if (model_old ^ rec.store_copy.1) != rec.ram_wv
                        && rec.store_copy.1 != rec.ram_wv ^ model_old
                    {
                        println!("RAMDIFF row {j} STORE new: engine_wv={:#x} model_new={:#x}", rec.ram_wv, model_old ^ rec.store_copy.1);
                        bad += 1;
                    }
                    let m = ((real & !7) >> 3) as usize
                        & ((1usize << mprove::memwire::RAM_A) - 1);
                    cells.insert(m, rec.ram_wv);
                }
                _ => {
                    // [default-port-noncolliding] off-lane rows: the model's
                    // default port (cell 0) value must equal the engine's
                    // off-lane RamR/RamWv (the no-op read/write events the
                    // memory argument checks).
                    let cell0 = cells.get(&0).copied().unwrap_or(0);
                    if rec.ram_r != cell0 {
                        println!("RAMDIFF row {j} off-lane ram_r={:#x} model_cell0={:#x}", rec.ram_r, cell0);
                        bad += 1;
                    }
                    if rec.ram_wv != cell0 {
                        println!("RAMDIFF row {j} off-lane ram_wv={:#x} model_cell0={:#x}", rec.ram_wv, cell0);
                        bad += 1;
                    }
                }
            }
        }
        if bad > 0 {
            return Err(format!("{bad} RAM model/engine row mismatches"));
        }
    }
    let dual = mprove::protocol3::build_dual_with_records(
        &exp, &records, seed, 30,
    )?;
    // marith z = w | 1 | x(256); x from the public input poly
    let bits = marith::layout::Layout::public_input_poly(&seed);
    let total = dual.layout.total_cols() as usize;
    let mut zs: Vec<Vec<u8>> = Vec::with_capacity(dual.w_bits.rows());
    for u in 0..dual.w_bits.rows() {
        let w = dual.w_bits.to_row_bytes(u);
        let mut z = vec![0u8; total + 1 + 256];
        z[..w.len().min(total)].copy_from_slice(&w[..w.len().min(total)]);
        z[total] = 1; // the one
        for (j, b) in bits.iter().enumerate().take(256) {
            z[total + 1 + j] = b & 1;
        }
        zs.push(z);
    }
    // check s1 (widened to K coeffs) and s2 over every instance
    let s1w = mprove::protocol3::widen_s1(&dual.s1.mats);
    let mut bad = 0usize;
    for (name, mats) in [("s1", &s1w), ("s2", &dual.s2.mats)] {
        for row in &mats.rows {
            for (i, z) in zs.iter().enumerate() {
                if marith::r1cs::check_row(row, z, z).is_err() {
                    let info = if name == "s1" {
                        dual.s1.reg.info(row.id)
                    } else {
                        dual.s2.reg.info(row.id)
                    }
                    .map(|ci| (ci.name, ci.identity))
                    .unwrap_or(("?", "?"));
                    println!(
                        "VIOLATED {name} id={} {} | {} | instance {}",
                        row.id, info.0, info.1, i
                    );
                    bad += 1;
                    if bad > 40 {
                        return Err("too many violations (stopping)".into());
                    }
                }
            }
        }
        // next_rows: z_next = next instance (wrap to first)
        for row in &mats.next_rows {
            for i in 0..zs.len() {
                let z_next = &zs[(i + 1) % zs.len()];
                if marith::r1cs::check_row(row, &zs[i], z_next).is_err() {
                    println!("VIOLATED {name} NEXT id={} instance {}", row.id, i);
                    bad += 1;
                }
            }
        }
    }
    if bad == 0 {
        println!(
            "witness-check: ALL CONSTRAINTS HOLD ({} instances, {} s1 rows, {} s2 rows)",
            zs.len(),
            s1w.rows.len(),
            dual.s2.mats.rows.len()
        );
        Ok(())
    } else {
        Err(format!("{bad} violated rows"))
    }
}
