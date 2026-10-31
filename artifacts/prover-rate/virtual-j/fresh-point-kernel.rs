//! Diagnostic for the rejected "remove G and keep fresh consumers" route.
//! This is a native field invariant, not a forged C3 proof or soundness claim.
use mfield::{tower256::F256 as F, K};
use mhash::{dom, Transcript};

fn main() {
    let mut ts = Transcript::new("virtual-j-wrong-point-invariant");
    let fresh: Vec<K> = (0..9).map(|_| ts.challenge_field(dom::TWIST)).collect();
    let original: Vec<F> = (0..9)
        .map(|_| ts.challenge_field256(dom::VS_INNER))
        .collect();
    let weights = mpoly::eq_table(&fresh);
    let mut basis: Vec<Option<(u128, [u64; 3])>> = vec![None; 128];
    let mut kernel = None;
    for col in 0..129 {
        let mut v = weights[col].0;
        let mut mask = [0u64; 3];
        mask[col / 64] = 1 << (col % 64);
        for bit in (0..128).rev() {
            if (v >> bit) & 1 == 0 {
                continue;
            }
            if let Some((b, m)) = basis[bit] {
                v ^= b;
                for i in 0..3 {
                    mask[i] ^= m[i];
                }
            } else {
                basis[bit] = Some((v, mask));
                break;
            }
        }
        if v == 0 {
            kernel = Some(mask);
            break;
        }
    }
    let kernel = kernel.expect("129 vectors over 128 GF2 coordinates are dependent");
    let delta: Vec<K> = (0..512)
        .map(|i| {
            K(if i < 129 {
                ((kernel[i / 64] >> (i % 64)) & 1) as u128
            } else {
                0
            })
        })
        .collect();
    assert!(delta.iter().any(|x| *x == K::ONE));
    assert_eq!(mpoly::mle_eval(&delta, &fresh), K::ZERO);
    let different = mpoly::mle_eval256(&delta, &original);
    assert_ne!(different, F::ZERO);
    let count = delta.iter().filter(|x| **x == K::ONE).count();
    println!("FRESH_POINT_KERNEL fresh_evaluation_zero=true original_F256_evaluation_nonzero=true differing_bits={count}");
    println!(
        "kernel_mask={:016x}{:016x}{:016x}",
        kernel[2], kernel[1], kernel[0]
    );
    println!("scope=one native F128 evaluation cannot discharge the original F256 evaluation of an uncommitted bit table; not a full modified-proof acceptance");
}
