// standalone: time build_dual_relation (the verify_vs preamble) across log_t
use std::time::Instant;
fn main() {
    let a_rom: u32 = 9; // verify-scale's micro-pc width (adjust below from argv if given)
    for log_t in [7u32, 10, 12, 14, 16, 18, 20] {
        let t0 = Instant::now();
        match mprove::protocol3::build_dual_relation(a_rom, log_t) {
            Ok((dual, seg, w_vars)) => {
                println!(
                    "log_t={:>2} build_dual_relation {:>8.1} ms w_vars={} segs={}",
                    log_t,
                    t0.elapsed().as_secs_f64() * 1e3,
                    w_vars,
                    seg.segments.len()
                );
                let _ = dual;
            }
            Err(e) => println!("log_t={log_t} ERR {e}"),
        }
    }
}
