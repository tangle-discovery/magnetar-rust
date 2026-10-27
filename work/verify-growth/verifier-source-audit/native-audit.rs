//! Standalone source auditor. No protocol edits; build against checked rlibs.
use mfield::{K, tower256::F256};
use mhash::{Transcript, dom};
use mpcs::{rs::{self, PcsBasis}, tower, commit::LigeritoParams, evalarg};

// Independent bit-serial GF(2^128), no production multiply/square or sparse g.
fn mul(mut a: u128, mut b: u128) -> u128 {
    let mut z = 0;
    for _ in 0..128 {
        if b & 1 != 0 { z ^= a; }
        let carry = a >> 127;
        a <<= 1;
        if carry != 0 { a ^= 0x87; }
        b >>= 1;
    }
    z
}
fn pmul(a: &[u128], b: &[u128]) -> Vec<u128> {
    let mut out = vec![0; a.len()+b.len()-1];
    for (i,&x) in a.iter().enumerate() {
        if x == 0 { continue; }
        for (j,&y) in b.iter().enumerate() {
            if y != 0 { out[i+j] ^= mul(x,y); }
        }
    }
    out
}
fn peval(p: &[u128], x: u128) -> u128 {
    p.iter().rev().fold(0, |acc, &c| mul(acc,x)^c)
}
fn point(n: u32, b: usize) -> u128 {
    (0..n).filter(|i| b >> i & 1 != 0).fold(0, |acc,i| acc^tower::tau(i).0)
}
fn dense_basis(mu: u32) -> Vec<Vec<u128>> {
    let gs: Vec<Vec<u128>> = (0..mu).map(|i| {
        (0..1usize<<i).fold(vec![1], |p,j| pmul(&p, &[point(i,j),1]))
    }).collect();
    (0..1usize<<mu).map(|b| {
        let mut p = vec![1];
        for i in 0..mu { if b>>i&1 != 0 { p = pmul(&p, &gs[i as usize]); } }
        assert_eq!(p.len(), b+1);
        assert_eq!(p[b], 1); // monic distinct leading degrees => invertible basis
        p
    }).collect()
}
fn next(s: &mut u64) -> u64 {
    *s = s.wrapping_add(0x9e3779b97f4a7c15);
    let mut x = *s;
    x = (x ^ (x>>30)).wrapping_mul(0xbf58476d1ce4e5b9);
    x = (x ^ (x>>27)).wrapping_mul(0x94d049bb133111eb);
    x ^ (x>>31)
}
fn rk(s: &mut u64) -> K { K((next(s) as u128)<<64 | next(s) as u128) }
fn rf(s: &mut u64) -> F256 { F256 {lo:rk(s), hi:rk(s)} }
fn eq_bit(c: F256, bit: usize) -> F256 { if bit == 1 {c} else {F256::ONE+c} }
fn basis_oracle() {
    let mut s = 0x525354454e534f52;
    for _ in 0..1024 { let a=rk(&mut s); let b=rk(&mut s); assert_eq!(a.mul(b).0,mul(a.0,b.0)); }
    let mut encoder_checks=0;
    let mut dual_checks=0;
    let mut decoded=0;
    let mut canary_failures=0;
    for mu in 0..=6u32 {
        let n=1usize<<mu;
        let basis=dense_basis(mu);
        for e in 2..=4 {
            for sample in 0..4 {
                let v:Vec<K>=(0..n).map(|b| match sample {
                    0=>K::ZERO,
                    1=>K::from_bool(b==n-1),
                    _=>rk(&mut s),
                }).collect();
                let mut p=vec![0;n];
                for b in 0..n { for (d,&coef) in basis[b].iter().enumerate() {p[d]^=mul(v[b].0,coef);} }
                let encoded=rs::rs_extend_rate_basis(&v,e,PcsBasis::Tensor);
                assert_eq!(encoded.len(), n<<e);
                for j in 0..encoded.len() {
                    assert_eq!(encoded[j].0,peval(&p,point(mu+e,j)), "encoder mu={mu} e={e} sample={sample} row={j}");
                    encoder_checks+=1;
                }
                // Same code space, NOT same message or commitment across bases.
                let lag=rs::rs_extend_rate_basis(&encoded[..n],e,PcsBasis::Lagrange);
                assert_eq!(lag,encoded);
                // Real production inverse additive FFT gives monomial coefficients;
                // independent unitriangular back substitution recovers tensor message.
                let mono=rs::fft_interp(&encoded[..n]);
                assert_eq!(mono.iter().map(|x|x.0).collect::<Vec<_>>(),p);
                let mut residual=mono.iter().map(|x|x.0).collect::<Vec<_>>();
                let mut recovered=vec![0;n];
                for b in (0..n).rev() {
                    recovered[b]=residual[b];
                    for (d,&coef) in basis[b].iter().enumerate() { residual[d]^=mul(recovered[b],coef); }
                }
                assert!(residual.iter().all(|x|*x==0));
                assert_eq!(recovered,v.iter().map(|x|x.0).collect::<Vec<_>>()); decoded+=1;
                let xs=std::iter::once(0).chain((0..mu+e).map(|i|tower::tau(i).0)).chain((0..3).map(|_|rk(&mut s).0)).collect::<Vec<_>>();
                for x in xs {
                    let row=rs::tensor_row(K(x),mu);
                    let c:Vec<F256>=(0..mu).map(|_|rf(&mut s)).collect();
                    let mut dense=F256::ZERO;
                    for b in 0..n {
                        let w=peval(&basis[b],x);
                        assert_eq!(row[b].0,w);
                        let eq=(0..mu as usize).fold(F256::ONE,|z,i|z*eq_bit(c[i],b>>i&1));
                        dense=dense+eq*F256::from_k(K(w)); dual_checks+=1;
                    }
                    let factored=(0..mu as usize).fold(F256::ONE, |z,i|z*(F256::ONE+c[i]+c[i]*F256::from_k(K(peval(&basis[1<<i],x)))));
                    assert_eq!(dense,factored,"dual mu={mu} e={e}");
                    if mu>=2 && x==0 {
                        // Re-run the same comparison after corrupting production
                        // row coordinate 1, instead of adding a verdict constant.
                        let mut bad=F256::ZERO;
                        for b in 0..n {
                            let rb=if b==1 {row[b]+K::ONE} else {row[b]};
                            let eq=(0..mu as usize).fold(F256::ONE,|z,i|z*eq_bit(c[i],b>>i&1));
                            bad=bad+eq*F256::from_k(rb);
                        }
                        assert_ne!(bad,factored); canary_failures+=1;
                    }
                }
            }
        }
    }
    println!("DENSE_ORACLE_PASS encoder_values={encoder_checks} dual_values={dual_checks} inverse_cases={decoded} rejected_canaries={canary_failures}");
}
fn mixed_scenarios() {
    let shapes=[vec![(3,3)],vec![(4,3),(1,3)],vec![(5,3),(3,2),(1,2)],vec![(4,3),(0,4)]];
    let mut s=0x4d4958454444494d;
    let mut cases=0;
    for dims in shapes {
        let n=dims[0].0+dims[0].1;
        let table:Vec<K>=(0..1usize<<n).map(|_|rk(&mut s)).collect();
        let r:Vec<F256>=(0..n).map(|_|rf(&mut s)).collect();
        let mut v=F256::ZERO;
        for (b,&x) in table.iter().enumerate() {
            let eq=r.iter().enumerate().fold(F256::ONE,|z,(i,&c)|z*eq_bit(c,b>>i&1));
            v=v+eq*F256::from_k(x);
        }
        for e in 2..=4 {
            for basis in [PcsBasis::Tensor,PcsBasis::Lagrange] {
                let mut params=LigeritoParams::new(dims.clone(), 8).with_basis(basis);
                params.log_inv_rate=e;
                params.validate().unwrap();
                let (cm,matrix)=mpcs::commit::commit(&table,&params);
                let mut prover=evalarg::LigeritoProver::with_matrix(params.clone(),table.clone(),matrix);
                let seed=|v:F256| { let mut t=Transcript::new("verifier-source-audit-mixed-v1"); t.absorb_bytes(dom::PCS,&cm); for &c in &r {t.absorb_field256(dom::PCS,c);} t.absorb_field256(dom::PCS,v);t };
                let proof=prover.open(&mut seed(v),&r,v);
                assert!(evalarg::verify(&params,&cm,&r,v,&proof,&mut seed(v)));
                assert!(!evalarg::verify(&params,&cm,&r,v+F256::ONE,&proof,&mut seed(v+F256::ONE)));
                let mut corrupt=proof.clone(); corrupt.w=corrupt.w+F256::ONE;
                assert!(!evalarg::verify(&params,&cm,&r,v,&corrupt,&mut seed(v)));
                cases+=1;
                println!("MIXED_PASS dims={dims:?} e={e} basis={basis:?} low_queries=8_not_security_claim");
            }
        }
    }
    println!("MIXED_SCENARIOS_PASS cases={cases}");
}
fn fs_pin() {
    // Two distinct round polynomials both satisfy p(0)+p(1)=0.
    // Their challenges SHOULD depend on the message under Fiat-Shamir.
    let a=vec![F256::ZERO,F256::ONE,F256::ONE];
    let b=vec![F256::ONE,F256::ONE,F256::ONE];
    let mut ta=Transcript::new("source-audit-fs");
    let mut tb=Transcript::new("source-audit-fs");
    let mut va=msumcheck::SumcheckVerifier::new(F256::ZERO,1);
    let mut vb=msumcheck::SumcheckVerifier::new(F256::ZERO,1);
    let ra=va.round_with(&mut ta,dom::VS_INNER,&a,2).unwrap();
    let rb=vb.round_with(&mut tb,dom::VS_INNER,&b,2).unwrap();
    assert_eq!(ra,rb);
    let mut ca=Transcript::new("source-audit-fs");
    let mut cb=Transcript::new("source-audit-fs");
    for &v in &a { ca.absorb_field256(dom::VS_INNER,v); }
    for &v in &b { cb.absorb_field256(dom::VS_INNER,v); }
    assert_ne!(ca.challenge_field256(dom::VS_INNER),cb.challenge_field256(dom::VS_INNER));
    println!("FS_OMISSION_OBSERVED distinct_valid_rounds_same_challenge; calibrated_absorbed_control_differs; no_full_system_forgery_claimed");
}
fn main() { basis_oracle(); mixed_scenarios(); fs_pin(); }
