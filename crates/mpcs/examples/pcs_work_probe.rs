//! Non-mutating PCS component measurement. Uses production params and cached matrix.
use mfield::{tower256::F256, K};
use mhash::{dom, Sha256, Transcript};
use mpcs::{commit::commit, evalarg::{verify, LigeritoProver}, params::params_for_log_len};
use std::time::Instant;

fn cpu() -> f64 {
    let s = std::fs::read_to_string("/proc/self/stat").unwrap();
    let f: Vec<_> = s[s.rfind(')').unwrap()+2..].split_whitespace().collect();
    (f[11].parse::<u64>().unwrap() + f[12].parse::<u64>().unwrap()) as f64 / 100.0
}
fn rss() -> String {
    std::fs::read_to_string("/proc/self/status").unwrap().lines()
        .filter(|s| s.starts_with("VmRSS:") || s.starts_with("VmHWM:"))
        .collect::<Vec<_>>().join(" ")
}
fn hex(b: &[u8]) -> String { b.iter().map(|x|format!("{x:02x}")).collect() }
fn next(s: &mut u64) -> u64 {
    *s = s.wrapping_add(0x9e3779b97f4a7c15);
    let mut z = *s;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    z ^ (z >> 31)
}
fn constants(max_k: u32) {
    for k in 0..=max_k {
        let g = mpcs::tower::g_sparse(k);
        let zero = g.iter().filter(|(_,v)|v.0==0).count();
        let pow = g.iter().filter(|(_,v)|v.0.is_power_of_two() && v.0!=1).count();
        let one = g.iter().filter(|(_,v)|v.0==1).count();
        println!("sparse k={k} terms={} zero={zero} one={one} powx={pow} general={} gtau={:032x}",
            g.len(),g.len()-zero-pow-one,mpcs::tower::g_eval(k,mpcs::tower::tau(k)).0);
    }
}
fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a[1]=="constants" { constants(36); return; }
    let n: u32 = a[1].parse().unwrap();
    let mut seed: u64 = a[2].parse().unwrap();
    let p = params_for_log_len(n);
    println!("params n={n} dims={:?} queries={} log_inv_rate={} basis={:?} seed={seed}",p.dims,p.queries,p.log_inv_rate,p.basis);
    constants(p.dims[0].0);
    let mut h = Sha256::new();
    let table: Vec<K> = (0..1usize<<n).map(|_| {
        let v = K((next(&mut seed) as u128)<<64 | next(&mut seed) as u128);
        h.update(&v.canonical_bytes()); v
    }).collect();
    println!("table sha256={} elements={} {}",hex(&h.finalize()),table.len(),rss());
    let r: Vec<F256> = (0..n).map(|_| F256 {lo:K(next(&mut seed) as u128),hi:K(next(&mut seed) as u128)}).collect();
    let v = mpoly::mle_eval256(&table,&r);
    let c = cpu(); let t = Instant::now();
    let (root,mat) = commit(&table,&p);
    let wall = t.elapsed().as_secs_f64(); let used = cpu()-c;
    println!("phase=commit wall_s={wall:.9} cpu_s={used:.6} cpu_per_wall={:.6} streamed={} rows={} cols={} root={} {}",used/wall,mat.is_streamed(),mat.rows_total(),mat.row_width(),hex(&root),rss());
    let mut prover = LigeritoProver::with_matrix(p.clone(),table,mat);
    let mut tr = Transcript::new("pcs-work-probe-v1"); tr.absorb_bytes(dom::PCS,&root);
    let c = cpu(); let t = Instant::now();
    let proof = prover.open(&mut tr,&r,v);
    let wall = t.elapsed().as_secs_f64(); let used=cpu()-c;
    println!("phase=open wall_s={wall:.9} cpu_s={used:.6} cpu_per_wall={:.6} proof_bytes={} proof_sha256={} {}",used/wall,proof.to_bytes(&p).len(),hex(&mhash::sha256(&proof.to_bytes(&p))),rss());
    for (i,(rows,paths)) in proof.rows.iter().zip(&proof.paths).enumerate() {
        println!("opened level={i} rows={} row_elements={} path_hashes={}",rows.len(),rows.iter().map(Vec::len).sum::<usize>(),paths.iter().map(Vec::len).sum::<usize>());
    }
    let check = |pf: &mpcs::evalarg::LigeritoProof, value:F256| {
        let mut vt=Transcript::new("pcs-work-probe-v1"); vt.absorb_bytes(dom::PCS,&root);
        verify(&p,&root,&r,value,pf,&mut vt)
    };
    let c=cpu(); let t=Instant::now(); assert!(check(&proof,v));
    println!("phase=verify wall_s={:.9} cpu_s={:.6}",t.elapsed().as_secs_f64(),cpu()-c);
    assert!(!check(&proof,v.add(F256::ONE)));
    let mut bad=proof.clone(); bad.rows[0][0][0]=bad.rows[0][0][0].add(K::ONE);
    assert!(!check(&bad,v));
    println!("PCS_PROBE_OK honest=true wrong_value=false changed_row=false");
}
