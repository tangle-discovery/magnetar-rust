//! vs-profile (scratch, core lead) — time the phases of virtual_spartan_prove
//! to localize the T=128 cost cliff. NOT part of the product surface.
use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).map(|s| s.as_str()).unwrap_or("guests/fibonacci.elf");
    let bytes = std::fs::read(path).expect("elf");
    let prog = mvm::elf::load(&bytes).unwrap();
    let input = [0u8; 32];
    let sys = mprove::protocol3::build_vs(&prog, &input, 1 << 16).unwrap();
    eprintln!("q={} log_m={} n={} (a_rom={})", sys.dual.log_q(), sys.dual.log_m(), sys.dual.log_q() + sys.dual.log_m(), sys.a_rom);

    let t0 = Instant::now();
    let z = sys.dual.bin.z_tables(&sys.w_rows, &sys.x_rows).unwrap();
    let t1 = Instant::now();
    eprintln!("z_tables: {:?}", t1 - t0);

    // replicate block_tables for bin only, with matvec timing
    let rel = sys.dual.rel(mspartan::Rel::Bin);
    let (q, m) = (rel.q(), rel.base.m());
    let mut t_mat = std::time::Duration::ZERO;
    let mut tabs: [Vec<mfield::K>; 3] = [vec![mfield::K::ZERO; q * m], vec![mfield::K::ZERO; q * m], vec![mfield::K::ZERO; q * m]];
    for u in 0..q {
        let ta = Instant::now();
        let az = rel.base.a.matvec(&z[u]);
        let bz = rel.base.b.matvec(&z[u]);
        let cz = rel.base.c.matvec(&z[u]);
        t_mat += ta.elapsed();
        for rho in 0..m {
            tabs[0][rho * q + u] = az[rho];
            tabs[1][rho * q + u] = bz[rho];
            tabs[2][rho * q + u] = cz[rho];
        }
    }
    let t2 = Instant::now();
    eprintln!("block_tables(bin): {:?} (matvecs: {:?})", t2 - t1, t_mat);
    eprintln!("nnz(a)={} nnz(b)={} nnz(c)={}", rel.base.a.nnz(), rel.base.b.nnz(), rel.base.c.nnz());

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
