//! ShiftOut witness/router agreement property (regression for the sha256
//! ShiftOut mismatch, "618 rows at T=4096").
//!
//! The RouterShift stage (memwire_stages::shift_stage_prove) asserts, for
//! every cycle whose ROM lanes (hlo,hhi) are nonzero, that
//! `apply_shift(decode_routing(lanes)) == the ShiftOut segment word`. The
//! ROM's frozen encoding has FOUR kinds (VIRTUAL-ISA §1.4; kind 3 = SRLW,
//! lanes 12..15) and the router must be able to prove every one of them —
//! the router's kind space and decode_routing drifted once before (kind-3
//! lanes decoded as Sra broke sha256.elf). This property runs the
//! micro-executor over EVERY guest ELF and checks the exact per-record
//! relation the stage binds; it failed on sha256.elf and
//! sha256-merkle-path.elf before the router learned SRLW, and must stay
//! green for all guests.

use mvm::elf::load;
use mvm::micro::run_micro_with;
use mvm::virt::expand;

fn guests_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../guests")
}

#[test]
fn shift_out_segment_matches_router_for_every_guest() {
    let dir = guests_dir();
    let mut elfs: Vec<_> = std::fs::read_dir(&dir)
        .expect("guests/ dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().map(|x| x == "elf").unwrap_or(false))
        .collect();
    elfs.sort();
    assert!(elfs.len() >= 15, "expected the committed guest set");
    for p in elfs {
        let elf = std::fs::read(&p).unwrap();
        let prog = load(&elf).unwrap();
        let exp = expand(&prog).unwrap();
        let mut bad: Vec<String> = Vec::new();
        let mut routed = 0usize;
        // Generous budget: guests halt well within 2^10 cycles; the run
        // stops at the budget or halt, whichever first.
        let end = run_micro_with(&prog, &exp, [0x5a; 32], 1 << 14, &mut |rec| {
            let (hlo, hhi) = (rec.row.hlo, rec.row.hhi);
            assert!(
                hlo == 0 || hlo.count_ones() == 1,
                "{}: hlo not one-hot: {hlo:#06x}",
                p.display()
            );
            assert!(
                hhi == 0 || hhi.count_ones() == 1,
                "{}: hhi not one-hot: {hhi:#06x}",
                p.display()
            );
            if hlo == 0 {
                assert_eq!(hhi, 0, "{}: hhi set with hlo clear", p.display());
                assert_eq!(rec.shift_out, 0, "{}: shift_out set on a non-shift row", p.display());
                return;
            }
            routed += 1;
            let (k, m) = mprove::memwire::decode_routing(hlo, hhi);
            let want = mmem::router::apply_shift(k, m, rec.rs1v);
            if want != rec.shift_out {
                bad.push(format!(
                    "cycle {}: lanes=({hlo:#06x},{hhi:#06x}) -> ({k:?},{m}) apply={want:#018x} seg={:#018x}",
                    rec.micro_pc, rec.shift_out
                ));
            }
        })
        .unwrap_or_else(|e| panic!("{}: micro fault {e:?}", p.display()));
        let _ = end;
        assert!(
            bad.is_empty(),
            "{}: {} shift rows disagree with the router (first: {})",
            p.display(),
            bad.len(),
            bad.first().map(|s| s.as_str()).unwrap_or("")
        );
        eprintln!(
            "{}: {} routed rows OK",
            p.file_name().unwrap().to_string_lossy(),
            routed
        );
    }
}
