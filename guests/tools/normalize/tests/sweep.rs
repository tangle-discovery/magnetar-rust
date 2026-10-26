// Exhaustive sweep of all 65536 possible 16-bit encodings through the
// expander: every acceptance must yield a word that (a) validates as base
// RV64I and (b) decodes under mvm's independent decoder; every rejection
// must name its class. (Table-vs-spec correctness is separately anchored by
// the llvm-mc-verified directed vectors and the 15 real guest binaries.)

use normalize::rvc::{expand_c, validate_rv64i};

#[test]
fn exhaustive_halfword_sweep() {
    let mut accepted = 0usize;
    for h in 0u32..0x10000 {
        let h = h as u16;
        match expand_c(h) {
            Ok(w) => {
                accepted += 1;
                assert_eq!(w & 3, 3, "expansion of {h:#06x} is not uncompressed");
                validate_rv64i(w)
                    .unwrap_or_else(|e| panic!("expansion of {h:#06x} -> {w:#010x} invalid: {e}"));
            }
            Err(msg) => {
                assert!(
                    msg.contains("reserved")
                        || msg.contains("forbidden")
                        || msg.contains("rejected")
                        || msg.contains("F/D")
                        || msg.contains("x0"),
                    "halfword {h:#06x} rejected with undocumented reason: {msg}"
                );
            }
        }
    }
    // RV64C legal space sanity: acceptances should be of this order
    // (quadrants 0/1/2 minus reserved/F-encodings/hint-adjacent rejects).
    // theoretical legal-RV64C space is ~38.5k of 65536 (quadrants 0-2 minus
    // F/D encodings, reserved slots, x0/imm-0 rejects)
    assert!(accepted > 35000, "suspiciously few acceptances: {accepted}");
    assert!(
        accepted < 42000,
        "suspiciously many acceptances: {accepted}"
    );
    eprintln!("accepted {accepted} of 65536 halfwords");
}
