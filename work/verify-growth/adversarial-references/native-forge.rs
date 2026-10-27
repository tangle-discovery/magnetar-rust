//! Records-injectable attack harness; links unchanged release libraries.
//! Produces actual proof/public files for the independent native verifier CLI.
use std::{env, fs, path::Path};
use mprove::{c3, protocol3, wire::PublicJson};

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn main() {
    let args: Vec<String> = env::args().collect();
    let bytes = fs::read(&args[1]).unwrap();
    let prog = mvm::elf::load(&bytes).unwrap();
    let input: [u8;32] = fs::read(&args[2]).unwrap().try_into().unwrap();
    let exp = mvm::virt::expand(&prog).unwrap();
    let (honest, honest_out) = protocol3::run_guest_with_end(&prog, &exp, input, 4096).unwrap();
    let halt = honest.iter().position(|r| r.halted).unwrap();
    println!("COUNTS retired={} padded={} first_halted_row={} virtual_before_halt={}", honest[halt].retired, honest.len(), halt, halt);
    if args.len() == 3 { println!("output={}", hex(&honest_out)); return; }
    let folder = Path::new(&args[3]); fs::create_dir_all(folder).unwrap();
    let mut seen = std::collections::HashSet::new();
    for r in honest.iter().rev() {
        if !seen.insert(r.micro_pc) || r.micro_pc == exp.entry_micro_pc { continue; }
        let Ok((records, output)) = protocol3::run_guest_from_pc(&prog, &exp, input, 4096, r.micro_pc) else { continue; };
        if output.is_empty() || output == honest_out { continue; }
        println!("FORGE honest_entry={} decoy_entry={} honest_output={} forged_output={}",
            exp.entry_micro_pc, r.micro_pc, hex(&honest_out), hex(&output));
        let proof = c3::prove_c3_with_records(&prog, &exp, records, output.clone(), &input, r.micro_pc)
            .expect("a complete internally consistent forgery must be produced");
        let p = mprove::preprocess::preprocess(&prog).unwrap();
        let public = PublicJson { program_hex: hex(&p.vk.program_sha256), input_hex: hex(&input), output_hex: hex(&output) };
        fs::write(folder.join("forged.proof"), c3::c3_to_bytes(&proof)).unwrap();
        fs::write(folder.join("forged.json"), public.to_json()).unwrap();
        fs::write(folder.join("forged-vk.bin"), p.vk.to_bytes()).unwrap();
        println!("FORGED_PROOF_PRODUCED"); return;
    }
    panic!("no computation-skipping candidate changed the output");
}
