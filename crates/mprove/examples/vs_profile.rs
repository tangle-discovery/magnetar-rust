//! vs-profile (scratch, core lead) — time the phases of virtual_spartan_prove
//! to localize cost cliffs. NOT part of the product surface.
// [vs-ztables] the per-instance z_tables profiling section is gone with the
// materialization itself: the sparse-outer engine streams the lazy z view
// (zbits::ZLazy) and virtual_spartan_prove holds no per-instance tables.
use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args
        .get(1)
        .map(|s| s.as_str())
        .unwrap_or("guests/fibonacci.elf");
    let cycles: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1 << 7);
    let bytes = std::fs::read(path).expect("elf");
    let prog = mvm::elf::load(&bytes).unwrap();
    let input = [0u8; 32];
    let sys = mprove::protocol3::build_vs(&prog, &input, cycles).unwrap();
    eprintln!(
        "q={} log_m={} n={} (a_rom={})",
        sys.dual.log_q(),
        sys.dual.log_m(),
        sys.dual.log_q() + sys.dual.log_m(),
        sys.a_rom
    );

    // reference materialization of the per-instance z rows from the view
    // (small shapes only — this is the allocation the engine no longer makes)
    let rel = sys.dual.rel(mspartan::Rel::Bin);
    let (q, m) = (rel.q(), rel.base.m());
    let t0 = Instant::now();
    let suffix = rel.base.one_x_table(&sys.x);
    let z = mspartan::materialize_z_rows(&sys.w_rows, &suffix, &rel.base);
    let t1 = Instant::now();
    eprintln!("z_rows (reference, {} rows): {:?}", z.len(), t1 - t0);
    drop(z);

    let mut t_mat = std::time::Duration::ZERO;
    for u in 0..q.min(64) {
        let ta = Instant::now();
        let zf: Vec<mfield::K> = (0..m).map(|_| mfield::K::ZERO).collect();
        drop(rel.base.a.matvec(&zf));
        t_mat += ta.elapsed();
    }
    eprintln!("matvec sample ({} rows): {:?}", q.min(64), t_mat);
    eprintln!(
        "nnz(a)={} nnz(b)={} nnz(c)={}",
        rel.base.a.nnz(),
        rel.base.b.nnz(),
        rel.base.c.nnz()
    );

    let full = Instant::now();
    let mut ts = mhash::transcript::Transcript::new("vs-profile");
    let (_p, _) = mprove::protocol3::prove_vs(&sys, &input, &mut ts).unwrap();
    eprintln!("prove_vs total: {:?}", full.elapsed());

    // Layout width diagnosis (why is log_m so large?).
    let l = marith::layout::Layout::new(sys.a_rom, 30, sys.log_t);
    eprintln!(
        "layout: total_cols={} (2^{}); VS entries q*m = 2^{} * 2^{} = 2^{}; packed PCS n = log_m+log_t-3 = {}",
        l.total_cols(),
        l.log_total_cols(),
        sys.dual.log_q(),
        sys.dual.log_m(),
        sys.dual.log_q() + sys.dual.log_m(),
        sys.dual.log_m() + sys.dual.log_q() - 3
    );
}
