//! Adaptive round-message canary: no new field or transcript implementation.
use mfield::{K, tower256::F256};
use mhash::{Transcript,dom};
fn u32at(b: &[u8], i: usize) -> u32 {u32::from_le_bytes(b[i..i+4].try_into().unwrap())}
fn main() {
    let a:Vec<String>=std::env::args().collect();
    let mut p=std::fs::read(&a[1]).unwrap();
    let vk=std::fs::read(&a[2]).unwrap();
    let seed=std::fs::read(&a[3]).unwrap();
    assert_eq!(seed.len(),32);
    assert_eq!(&p[..4],b"MAGP"); assert_eq!(&vk[..4],b"MAGV");
    let lt=u32at(&p,8); let n=u32at(&p,20);
    assert!(lt>0); assert_eq!(u32at(&p,24),4);
    let mut ts=Transcript::new("magnetar-m3-c3");
    ts.absorb_u32(dom::VSO,u32at(&vk,75));
    ts.absorb_u32(dom::VSO,lt);
    ts.absorb_bytes(dom::VSO,&seed);
    for _ in 0..n {ts.challenge_field256(dom::VS_TAU_BIN);}
    for _ in 0..n {ts.challenge_field256(dom::VS_TAU_FLD);}
    let r=ts.challenge_field256(dom::VS_RINST);
    let original=p.clone();
    // h(X)=X(X+1)(X+r): preserves both Boolean sum and evaluation at r.
    for i in 0..4usize {
        let x=F256::from_k(K(i as u128));
        let h=x.mul(x.add(F256::ONE)).mul(x.add(r));
        let start=28+32*i;
        let old=F256::from_canonical_bytes(p[start..start+32].try_into().unwrap());
        p[start..start+32].copy_from_slice(&old.add(h).canonical_bytes());
    }
    assert_ne!(original,p);
    let changed=original.iter().zip(&p).filter(|(a,b)|a!=b).count();
    std::fs::write(&a[4],&p).unwrap();
    println!("ADAPTIVE_ROUND_MUTATION log_t={lt} rounds={n} challenge={r:?} changed_bytes={changed}");
}
