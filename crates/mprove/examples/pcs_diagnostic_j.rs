//! Isolated unsafe-baseline diagnostics; never invoked by product binaries.
use mfield::{K, tower256::F256};
use mhash::{dom, Transcript};
use mpcs::{commit, evalarg, mosaic, params, ringswitch};
use std::time::Instant;

fn cpu() -> f64 {
    let mut r: libc::rusage = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut r) }, 0);
    r.ru_utime.tv_sec as f64 + r.ru_stime.tv_sec as f64
        + (r.ru_utime.tv_usec + r.ru_stime.tv_usec) as f64 / 1e6
}
fn phase<T>(name: &str, f: impl FnOnce() -> T) -> T {
    let c = cpu(); let t = Instant::now(); let v = f();
    let wall = t.elapsed().as_secs_f64(); let used = cpu() - c;
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let kb = |key: &str| status.lines().find(|x| x.starts_with(key)).unwrap().split_whitespace().nth(1).unwrap().parse::<u64>().unwrap();
    println!("PHASE {name} wall_s={wall:.6} cpu_s={used:.6} cpu_per_wall={:.3} rss_kib={} hwm_kib={}", used / wall, kb("VmRSS:"), kb("VmHWM:"));
    v
}
fn seed_tr(cm: &[u8; 32], r: &[F256], v: F256) -> Transcript {
    let mut tr = Transcript::new("pcs-diagnostic-j");
    tr.absorb_bytes(dom::PCS, cm);
    for x in r { tr.absorb_field256(dom::PCS, *x); }
    tr.absorb_field256(dom::PCS, v); tr
}
fn matrix(n: u32, streamed: bool) {
    commit::set_encode_threads(8);
    commit::set_stream_cols_max_bytes(if streamed { 1 } else { usize::MAX });
    let p = params::params_for_log_len(n);
    let mut tr = Transcript::new("pcs-diag-input");
    let t: Vec<K> = (0..1usize << n).map(|_| tr.challenge_field(dom::PCS)).collect();
    let r: Vec<F256> = (0..n).map(|_| tr.challenge_field256(dom::PCS)).collect();
    assert!(r.iter().all(|x| x.hi != K::ZERO));
    let v = phase("oracle_mle", || mpoly::mle_eval256(&t, &r));
    let (cm, mat) = phase("commit", || commit::commit(&t, &p));
    let rows = mat.rows_total(); let width = mat.row_width();
    println!("MATRIX n={n} dims={:?} streamed={} packed_bytes={} encoded_values={} encoded_bytes={} row_bytes={} leaf_hashes={} node_hashes={} digest_tree_bytes={} sha256_compression_blocks={} queries={} rate_log={}", p.dims, mat.is_streamed(), t.len()*16, rows*width, rows*width*16, width*16, rows, rows-1, (2*rows-1)*32, rows*((width*16+18).div_ceil(64))+(rows-1)*2, p.queries, p.log_inv_rate);
    let q: Vec<usize> = (0..p.queries.min(rows)).map(|i| i * rows / p.queries.min(rows)).collect();
    let opened = phase("rows_extract", || mat.open_rows(&q, &t));
    for (&qi, (row,path)) in q.iter().zip(&opened) {
        let bytes: Vec<u8> = row.iter().flat_map(|x| x.canonical_bytes()).collect();
        assert!(commit::verify_row(&cm, qi, &bytes, path));
    }
    let mut prover = evalarg::LigeritoProver::with_matrix(p.clone(), t, mat);
    let proof = phase("evaluation_open", || prover.open(&mut seed_tr(&cm, &r, v), &r, v));
    println!("PROOF bytes={} sha256={:02x?}", proof.to_bytes(&p).len(), mhash::sha2::sha256(&proof.to_bytes(&p)));
    let check = |cm: &[u8;32], r: &[F256], v: F256, pr: &evalarg::LigeritoProof| evalarg::verify(&p, cm, r, v, pr, &mut seed_tr(cm,r,v));
    assert!(phase("evaluation_verify", || check(&cm, &r, v, &proof)));
    let mut bad_cm = cm; bad_cm[0] ^= 1;
    assert!(!check(&bad_cm, &r, v, &proof));
    assert!(!check(&cm, &r, v + F256::ONE, &proof));
    let mut bad_r = r.clone(); bad_r[0] = bad_r[0] + F256::ONE;
    assert!(!check(&cm, &bad_r, v, &proof));
    let mut pr = proof.clone(); pr.rows[0][0][0] = pr.rows[0][0][0] + K::ONE;
    assert!(!check(&cm, &r, v, &pr));
    let mut pr = proof.clone(); pr.paths[0][0][0][0] ^= 1;
    assert!(!check(&cm, &r, v, &pr));
    let mut pr = proof.clone(); pr.rounds[0][0] = pr.rounds[0][0] + F256::ONE;
    assert!(!check(&cm, &r, v, &pr));
    let mut pr = proof.clone(); pr.w = pr.w + F256::ONE;
    assert!(!check(&cm, &r, v, &pr));
    println!("REJECT matrix commitment,value,point,row,path,round,terminal=7/7 honest=1/1 root={cm:02x?}");
}
fn batch(l: usize, cap: usize) {
    commit::set_encode_threads(8);
    let ml = mosaic::MosaicLayout::with_log_len(&[l-1,l-2], l).unwrap();
    let mut g = vec![K::ZERO; 1 << (l-7)];
    // Components are the nonconstant Boolean polynomial x_0; independent
    // closed-form evaluation is r[0], so oracle doesn't share the batch code.
    for i in 0..2 {
        let start = ml.block_start(i) / 128; let count = (1 << ml.log_len(i)) / 128;
        for x in &mut g[start..start+count] { *x = K(0xaaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa_aaaa); }
    }
    let mut tr = Transcript::new("batch-input-j");
    let claims: Vec<_> = (0..2).map(|i| { let r: Vec<_> = (0..ml.log_len(i)).map(|_| tr.challenge_field256(dom::MOSAIC)).collect(); let v=r[0]; (i,r,v) }).collect();
    println!("BATCH l={l} cap={cap} packed_bytes={} logical_bits={} active_bits={} claim_weight={} cap_f256_bytes={}",g.len()*16,1usize<<l,3usize<<(l-2),3usize<<(l-2),32usize<<cap);
    let fresh = || Transcript::new("batch-diagnostic-j");
    let b = phase("mosaic_batch", || mosaic::prove_batch_with_cap_packed(&mut fresh(), &ml, &g, &claims, cap));
    assert!(mosaic::verify_batch(&mut fresh(), &ml, &claims, &b.round_msgs, b.v_G).is_ok());
    let mut bad = b.round_msgs.clone(); bad[0][0] = bad[0][0] + F256::ONE;
    assert!(mosaic::verify_batch(&mut fresh(), &ml, &claims, &bad, b.v_G).is_err());
    let prefix=|| { let mut tr=fresh(); mosaic::verify_batch(&mut tr,&ml,&claims,&b.round_msgs,b.v_G).unwrap(); tr };
    let mut trp=prefix();
    let rs=phase("ring_switch", || ringswitch::prove_ringswitch_with_eval_packed(&mut trp,&g,&b.r_G,b.v_G));
    let mut trv=prefix();
    ringswitch::check_ringswitch(&mut trv,&b.r_G,b.v_G,&rs.0).unwrap();
    let mut badrs=rs.0.clone(); badrs.s[0]=badrs.s[0]+F256::ONE;
    assert!(ringswitch::check_ringswitch(&mut prefix(),&b.r_G,b.v_G,&badrs).is_err());
    let mut badrs=rs.0.clone(); badrs.rounds[0][0]=badrs.rounds[0][0]+F256::ONE;
    assert!(ringswitch::check_ringswitch(&mut prefix(),&b.r_G,b.v_G,&badrs).is_err());
    let mut badrs=rs.0.clone(); badrs.final_value=badrs.final_value+F256::ONE;
    assert!(ringswitch::check_ringswitch(&mut prefix(),&b.r_G,b.v_G,&badrs).is_err());
    println!("REJECT batch_round,ring_s=2/2 honest=2/2");
    println!("REJECT ring_round,ring_terminal=2/2 with_exact_honest_prefix");
}
fn geometry(a: u32, lt: u32, ll: u32) {
    let lay=marith::layout::Layout::new(a,30,lt);
    let extras=mprove::c3::stage_extra_lens(lt,ll,a);
    let (ml,codes,l)=mprove::pcs::mosaic_layout_for(a,lt,&extras).unwrap();
    let mut sum=0u128;
    for i in 0..ml.n_components() { let bits=1u128<<ml.log_len(i); sum+=bits; println!("COMP code={} log_bits={} bits={bits} packed_bytes={}",codes[i],ml.log_len(i),bits/8); }
    println!("GEOMETRY a_rom={a} log_t={lt} log_l2={ll} w_vars={} l={l} components={} active_bits={sum} padded_bits={} packed_g_bytes={} witness_bytes={} tape_clone_bytes={}",lay.total_cols(),ml.n_components(),1u128<<l,(1u128<<l)/8,(lay.total_cols() as u128)*(1u128<<lt)/8,mprove::memstages::tape_component_lens(lt,ll).iter().map(|(_,n)|(1u128<<n)/8).sum::<u128>());
    println!("PARAMS {:?}",params::params_for_log_len((l-7) as u32));
    // Proposal arithmetic only. No production layout or protocol changes.
    // Hold all non-RAM components fixed and replace the six 9-bit chunks
    // by eighteen 3-bit chunks (27 address bits, still exact one-hot factors).
    let mut lens: Vec<usize>=(0..ml.n_components()).map(|i|ml.log_len(i)).collect();
    let ram_start=lay.seg_subcubes().len()+extras.len()-10;
    assert!(lens[ram_start..ram_start+6].iter().all(|&x|x==lt as usize+9));
    lens.splice(ram_start..ram_start+6, std::iter::repeat_n(lt as usize+3,18));
    let mut lp=l;
    for candidate in (lt as usize+lay.log_total_cols() as usize)..=l {
        if mosaic::MosaicLayout::with_log_len(&lens,candidate).is_ok() { lp=candidate;break; }
    }
    let proposed_active=lens.iter().map(|&x|1u128<<x).sum::<u128>();
    println!("PROPOSAL_ONLY ram_d=9 ram_width=3 active_bits={proposed_active} l={lp} packed_g_bytes={} top_encoded_bytes={} gains=UNKNOWN",(1u128<<lp)/8,1u128<<lp);
}
fn tape(elf: &str, budget: u64, output: &str) {
    let prog=mvm::elf::load(&std::fs::read(elf).unwrap()).unwrap();
    let sys=phase("build_vs", || mprove::protocol3::build_vs(&prog,&[0;32],budget).unwrap());
    let layout=marith::layout::Layout::new(sys.a_rom,30,sys.log_t);
    let base=layout.segs.iter().find(|s| s.id==marith::layout::SegId::Tape).unwrap().base;
    let output=std::fs::read(output).unwrap();
    let tt=phase("build_tape_tables", || mprove::memstages::build_tape_tables(&sys.w_rows,base as usize,&output,sys.log_t).unwrap());
    let bytes=tt.bits.iter().map(|b| (b.bits+7)/8).sum::<usize>();
    let copies=phase("clone_tape_for_early_commit", || tt.bits.iter().map(|b| (**b).clone()).collect::<Vec<_>>());
    assert_eq!(copies.len(),tt.bits.len());
    for (x,y) in copies.iter().zip(&tt.bits) { for i in 0..x.bits { assert_eq!(x.bit(i),y.bit(i)); } }
    println!("TAPE a_rom={} log_t={} log_l2={} tables={} copied_bytes={bytes} packed_live_plus_copy_bytes={}",sys.a_rom,sys.log_t,tt.log_l2,tt.bits.len(),bytes*2);
}
fn main() {
    let a: Vec<_>=std::env::args().collect();
    match a[1].as_str() {
        "matrix" => matrix(a[2].parse().unwrap(),a[3]=="stream"),
        "batch" => batch(a[2].parse().unwrap(),a[3].parse().unwrap()),
        "geometry" => geometry(a[2].parse().unwrap(),a[3].parse().unwrap(),a[4].parse().unwrap()),
        "tape" => tape(&a[2],a[3].parse().unwrap(),&a[4]),
        _=>panic!("matrix n stream|material; batch l cap; geometry a_rom log_t log_l2"),
    }
}
