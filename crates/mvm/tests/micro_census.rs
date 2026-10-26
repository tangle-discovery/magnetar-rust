//! Micro-cycle census: for each committed guest, run the micro-expansion and
//! print the real virtual-cycle count v_real (what --cycles must bound) and
//! the padded t = next_pow2(v_real).
use mvm::elf::load;
use mvm::micro::run_micro_with;
use mvm::virt::expand;

#[test]
fn micro_cycle_census() {
    let guests = [
        "fibonacci",
        "hot-cell-increment",
        "stream-copy",
        "pointer-chase",
        "binary-search",
        "radix-sort-u64",
        "lz4-decode",
        "varint-decode",
        "sha256",
        "keccak-f1600",
        "sha256-merkle-path",
        "erc20-transfer",
        "erc20-transfer-from",
        "erc20-mixed-block",
        "evm-erc20-transfer",
    ];
    for g in guests {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../guests/")
            .join(format!("{g}.elf"));
        let Ok(bytes) = std::fs::read(&p) else {
            eprintln!("micro {g}: ELF missing, skipped");
            continue;
        };
        let prog = load(&bytes).expect("load");
        let exp = expand(&prog).expect("expand");
        let mut n = 0u64;
        let mut last_pc = 0u32;
        let mut halted_at: Option<u64> = None;
        let end = run_micro_with(&prog, &exp, [0u8; 32], 1 << 22, &mut |r| {
            if halted_at.is_none() {
                n += 1;
                last_pc = r.micro_pc;
                if r.halted {
                    halted_at = Some(n);
                }
            }
        })
        .expect("run");
        let _ = end;
        let Some(_) = halted_at else {
            eprintln!("micro {g}: NOT HALTED");
            continue;
        };
        let t = n.next_power_of_two();
        eprintln!(
            "micro {g}: v_real={n} padded_t={t} log_t={} last_pc={last_pc:#x}",
            t.trailing_zeros()
        );
    }
}
