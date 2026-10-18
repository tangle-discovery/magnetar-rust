// VS stage-cost bench: build_vs + prove at the current layout width.
use std::time::Instant;

fn load_fib() -> mvm::elf::Program {
    let bytes = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../guests/committed/fibonacci.elf"),
    )
    .expect("elf");
    mvm::elf::load(&bytes).expect("load")
}

#[test]
fn vs_stage_bench() {
    let prog = load_fib();
    let input = [0u8; 32];
    let t0 = Instant::now();
    let sys = mprove::protocol3::build_vs(&prog, &input, 1 << 12).expect("build_vs");
    let t_build = t0.elapsed();
    let m = sys.dual.log_m();
    let w_vars = sys.dual.bin.base.w_vars;
    let q = sys.dual.log_q();
    let segs = sys.seg.segments.len();
    eprintln!(
        "VS-BENCH before: log_t={} total_cols={} w_vars={} m={} q={} segs={} build={:?}",
        sys.log_t,
        1u64 << sys.seg.log_cols(),
        w_vars,
        m,
        q,
        segs,
        t_build
    );
    // table footprint: per instance, per relation: block tables are q*m K-elems x3
    let bytes_per_table = 3usize * (1usize << q) * (1usize << m) * 16;
    eprintln!(
        "VS-BENCH tables: {} MiB per relation (x2), total {} MiB",
        bytes_per_table / (1 << 20),
        2 * bytes_per_table / (1 << 20)
    );
    let mut ts = mhash::transcript::Transcript::new("bench");
    let t1 = Instant::now();
    let (proof, _claims) = mprove::protocol3::prove_vs(&sys, &input, &mut ts).expect("prove");
    let t_prove = t1.elapsed();
    eprintln!(
        "VS-BENCH prove: {:?} (proof outer rounds {}x2, inner {})",
        t_prove,
        proof.outer[0].len(),
        proof.inner.len()
    );
}
