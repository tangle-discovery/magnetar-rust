//! Non-proving cycle instrument. Compile against the offline workspace rlibs.
//! Reports both interpreters' explicit halt status, not merely a zero CLI exit.
use std::path::Path;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 && args.len() != 5 {
        return Err("usage: audit-native-cycles <program.elf> <seed.bin> <native-budget> [virtual-budget]".into());
    }
    let elf = std::fs::read(Path::new(&args[1])).map_err(|e| e.to_string())?;
    let input = std::fs::read(Path::new(&args[2])).map_err(|e| e.to_string())?;
    let seed: [u8; 32] = input.try_into().map_err(|_| "seed must contain exactly32 bytes")?;
    let budget: u64 = args[3].parse().map_err(|_| "invalid native budget")?;
    if budget == 0 { return Err("native budget must be positive".into()); }
    let program = mvm::elf::load(&elf).map_err(|e| format!("mvm load: {e}"))?;
    let actual = mvm::interp::run(&program, seed, budget)
        .map_err(|e| format!("mvm fault: {e:?}"))?;
    let reference = normalize::interp::run(&elf, &seed, budget)
        .map_err(|e| format!("normalize fault: {e}"))?;
    let halted = matches!(actual, mvm::interp::RunEnd::Halted { .. });
    let agrees = halted == reference.halted && actual.cycles() == reference.cycles
        && actual.output() == reference.output;
    let mut expanded = String::new();
    if let Some(value) = args.get(4) {
        let limit: u64 = value.parse().map_err(|_| "invalid virtual budget")?;
        if limit == 0 { return Err("virtual budget must be positive".into()); }
        let expansion = mvm::virt::expand(&program).map_err(|e| format!("expand: {e}"))?;
        let mut rows = 0u64;
        let mut first_halted_row = None;
        let end = mvm::micro::run_micro_with(&program, &expansion, seed, limit, &mut |row| {
            if row.halted && first_halted_row.is_none() { first_halted_row = Some(rows); }
            rows += 1;
        }).map_err(|e| format!("micro fault: {e:?}"))?;
        let (micro_halted, cycles, retired, output) = match end {
            mvm::micro::MicroEnd::Halted { cycles, retired, output } => (true, cycles, retired, output),
            mvm::micro::MicroEnd::NotHalted { cycles, retired, output } => (false, cycles, retired, output),
        };
        let first = first_halted_row.map_or("null".into(), |n| n.to_string());
        expanded = format!(",\"micro\":{{\"virtual_budget\":{limit},\"halted\":{micro_halted},\"virtual_rows\":{cycles},\"retired_native\":{retired},\"first_halted_row_zero_based\":{first},\"output\":\"{}\"}}", hex(&output));
    }
    println!("{{\"budget\":{budget},\"mvm\":{{\"halted\":{halted},\"cycles\":{},\"output\":\"{}\"}},\"normalize\":{{\"halted\":{},\"cycles\":{},\"output\":\"{}\"}},\"agrees\":{agrees}{expanded}}}",
        actual.cycles(), hex(actual.output()), reference.halted, reference.cycles,
        hex(&reference.output));
    if !agrees { return Err("native interpreter disagreement".into()); }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("audit-native-cycles: {error}");
        std::process::exit(1);
    }
}
