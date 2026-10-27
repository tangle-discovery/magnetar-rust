//! tape-repro (core-3 scratch): localize the tape-stage verify failure on
//! stream-copy/varint/lz4. Standalone prove_tape/verify_tape on identical
//! inputs, plus the S1 carry diagnostic. Not part of the product surface.
use mhash::dom;
use mhash::transcript::Transcript;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args
        .get(1)
        .map(|s| s.as_str())
        .unwrap_or("guests/stream-copy.elf");
    let budget: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1 << 13);
    let bytes = std::fs::read(path).expect("elf");
    let input = [0u8; 32];
    let prog = mvm::elf::load(&bytes).unwrap();

    // ---- prove side: statement + output absorbed, then prove_tape ----
    let sys = mprove::protocol3::build_vs(&prog, &input, budget).expect("build_vs");
    let exp = mvm::virt::expand(&prog).unwrap();
    let end = mvm::micro::run_micro(&prog, &exp, input, budget).expect("run");
    let out = match end {
        mvm::micro::MicroEnd::Halted { output, .. } => output,
        _ => panic!("no halt"),
    };
    let mut ts = Transcript::new(mprove::c3::C3_TRANSCRIPT);
    let (vs_proof, _) = mprove::protocol3::prove_vs(&sys, &input, &mut ts).expect("prove_vs");
    ts.absorb_bytes(dom::VSO, &out);

    let layout = marith::layout::Layout::new(sys.a_rom, 30, sys.log_t);
    let tape_spec = layout
        .segs
        .iter()
        .find(|s| s.id == marith::layout::SegId::Tape)
        .cloned()
        .unwrap();
    let tape_base = tape_spec.base as usize;
    let tape_code = marith::layout::SegId::Tape.code();
    let tape_alloc = tape_spec.alloc.trailing_zeros() as usize;
    let tt = mprove::memstages::build_tape_tables(&sys.w_rows, tape_base, &out, sys.log_t).unwrap();
    let log_l2 = tt.log_l2;
    let t = 1usize << sys.log_t;
    let mut tape_tab = msumcheck::BitTab::zeroed((1usize << tape_alloc) * t);
    for i in 0..tape_tab.bits {
        if sys
            .w_rows
            .bit_padded(i >> tape_alloc, tape_base + (i & ((1 << tape_alloc) - 1)))
            & 1
            == 1
        {
            tape_tab.set_bit(i);
        }
    }
    let tape_bits: std::sync::Arc<msumcheck::BitTab> = std::sync::Arc::new(tape_tab);
    let (tape_proof, _claims) =
        mprove::memstages::prove_tape(&tt, tape_code, tape_alloc, &tape_bits, &mut ts)
            .expect("prove_tape");

    // ---- verify side: mirror the transcript exactly (no canary pollution) ----
    let vs_bytes = mprove::protocol3::vs_proof_to_bytes(&vs_proof);
    let vs_proof2 = mprove::protocol3::vs_proof_from_bytes(&vs_bytes).unwrap();
    let tape_bytes = mprove::memstages::tape_stage_to_bytes(&tape_proof);
    let tape_proof2 = mprove::memstages::tape_stage_from_bytes(&tape_bytes).unwrap();

    let mut ts2 = Transcript::new(mprove::c3::C3_TRANSCRIPT);
    let _claims_v =
        mprove::protocol3::verify_vs(sys.a_rom, sys.log_t, &input, &vs_proof2, &mut ts2)
            .expect("verify_vs");
    ts2.absorb_bytes(dom::VSO, &out);
    let tape_res = mprove::memstages::verify_tape(
        sys.log_t,
        log_l2,
        out.len(),
        tape_code,
        tape_alloc,
        &out,
        &tape_proof2,
        &mut ts2,
    );

    eprintln!(
        "guest={} log2_t={} out_len={} log_l2={}",
        path,
        sys.log_t,
        out.len(),
        log_l2
    );
    eprintln!(
        "tape_verify standalone: {}",
        match &tape_res {
            Ok(_) => "PASS".into(),
            Err(e) => format!("FAIL {e}"),
        }
    );
    // S1 carry diagnostic: raw sum of OFF + LF + OFFS over all rows, and the
    // per-row overlap count (carry in integer acc + len).
    let mut raw = mfield::K::ZERO;
    let mut carry_rows = 0usize;
    for u in 0..t {
        raw = raw + tt.f_off[u] + tt.f_lf[u] + tt.f_offs[u];
        if tt.f_off[u].0 & tt.f_lf[u].0 != 0 {
            carry_rows += 1;
        }
    }
    eprintln!("S1_raw_sum={:x} carry_rows={}/{}", raw.0, carry_rows, t);
    let mut pat = Vec::new();
    let mut acc = 0u64;
    for u in 0..t.min(10) {
        pat.push((acc, tt.f_lf[u].0 as u64));
        acc += tt.f_lf[u].0 as u64;
    }
    eprintln!("first_rows(acc,len): {:?}", pat);
}
