fn main() {
    use std::time::Instant;
    let a = mfield::K(0x9E3779B97F4A7C15_123456789ABCDEF0);
    let b = mfield::K(0xF00DBAAB12345678_DEADBEEFCAFEBABE);
    let t = Instant::now();
    let mut acc = mfield::K(1);
    for i in 0..10_000_000u64 {
        acc = acc.mul(a).add(b.mul(mfield::K(i as u128)));
    }
    println!("K mul: {:?} acc={}", t.elapsed(), acc.0 & 1);
    let fa = mfield::tower256::F256::from_k(a);
    let fb = mfield::tower256::F256::from_k(b);
    let t2 = Instant::now();
    let mut facc = mfield::tower256::F256::ONE;
    for i in 0..10_000_000u64 {
        facc = facc
            .mul(fa)
            .add(fb.mul(mfield::tower256::F256::from_k(mfield::K(i as u128))));
    }
    println!("F256 mul: {:?} acc={}", t2.elapsed(), facc.lo.0 & 1);
    println!("clmul available: {}", mfield::clmul_available());
}
