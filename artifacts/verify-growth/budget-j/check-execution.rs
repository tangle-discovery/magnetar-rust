//! Architectural interpreter cross-check, independent of the micro execution.
use std::path::Path;

fn main() {
    let directory = std::env::args().nth(1).expect("fixture directory");
    let root = Path::new(&directory);
    let mut input = [0; 32];
    for (i, b) in input.iter_mut().enumerate() { *b = i as u8; }
    for (name, retired) in [("tiny", 3), ("loop2049", 2049)] {
        let bytes = std::fs::read(root.join(format!("{name}.elf"))).unwrap();
        let program = mvm::elf::load(&bytes).unwrap();
        for n in [retired - 1, retired, retired + 1] {
            let end = mvm::interp::run(&program, input, n).unwrap();
            assert_eq!(matches!(end, mvm::interp::RunEnd::Halted { .. }), n >= retired);
            assert_eq!(end.cycles(), n.min(retired));
            println!("ARCHITECTURAL_EXECUTION {name} requested={n} end={end:?}");
        }
    }
    println!("INDEPENDENT_ARCHITECTURAL_BUDGET_PASS");
}
