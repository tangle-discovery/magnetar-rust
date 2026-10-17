use mfield::K;
use mpcs::rs::rs_extend;

fn splitmix(s: &mut u64) -> u64 {
    *s = s.wrapping_add(0x9E3779B97F4A7C15);
    let z = *s;
    let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
    (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB)
}

fn rand_k(s: &mut u64) -> K {
    K(((splitmix(s) as u128) << 64) | splitmix(s) as u128)
}

fn main() {
    for mu in [8u32, 10, 12] {
        let n = 1usize << mu;
        let mut s = 42u64;
        let msg: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
        let t0 = std::time::Instant::now();
        let ext = rs_extend(&msg);
        let dt = t0.elapsed();
        assert_eq!(ext.len(), 4 * n);
        assert_eq!(ext[0], msg[0]);
        println!("mu={mu}: rs_extend {n} -> {} in {:?}", ext.len(), dt);
    }
}
