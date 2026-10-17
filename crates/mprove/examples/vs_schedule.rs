//! REFEREE: demonstrate that all Virtual-Spartan challenges in the c3
//! pipeline are a deterministic function of (a_rom, log_t, input) ALONE —
//! no prover message (round polys, terminals, witness) enters the
//! transcript before they are drawn. Evidence for finding R3-M3.
use mhash::dom;
use mhash::transcript::Transcript;
use mprove::c3::C3_TRANSCRIPT;

fn main() {
    let a_rom = 12u32; // arbitrary plausible layout value
    let log_t = 13u32;
    let input = [7u8; 32];

    // This is EXACTLY what prove_vs/verify_vs absorb before the VS stage
    // (protocol3.rs absorb_vs_statement); mspartan/virtual.rs then draws
    // tau_bin, tau_fld, per-round RINST/RROW, alpha, inner from this state
    // with ZERO further absorbs (grep: no absorb call exists in mspartan).
    let mut ts = Transcript::new(C3_TRANSCRIPT);
    ts.absorb_u32(dom::VSO, a_rom);
    ts.absorb_u32(dom::VSO, log_t);
    ts.absorb_bytes(dom::VSO, &input);

    // First challenges of the VS stage, in virtual.rs order:
    let n_inst = 4usize;
    let tau_bin: Vec<_> = (0..n_inst).map(|_| ts.challenge_field(dom::VS_TAU_BIN)).collect();
    let tau_fld: Vec<_> = (0..n_inst).map(|_| ts.challenge_field(dom::VS_TAU_FLD)).collect();
    let r0 = ts.challenge_field(dom::VS_RINST);

    println!("VS challenge schedule derivable from (a_rom={a_rom}, log_t={log_t}, input) with NO proof bytes:");
    println!("  tau_bin[0] = {:032x}", tau_bin[0].0);
    println!("  tau_fld[0] = {:032x}", tau_fld[0].0);
    println!("  rinst[0]   = {:032x}", r0.0);
    println!("Any prover can compute the ENTIRE schedule (every round challenge, alpha, inner)");
    println!("before choosing round polynomials or the witness table G (cm_g is only committed");
    println!("in the PCS stage afterwards) => per-round d/|K| knowledge errors do not apply.");
}
