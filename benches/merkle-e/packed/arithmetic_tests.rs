// Independent lane-arithmetic checks; no Merkle answers enter these tests.
#[path="pair.rs"]
#[allow(dead_code)]
mod pair;
fn pack(lo:u32,hi:u32)->u64 {(lo as u64)|((hi as u64)<<32)}
fn reference(xs:&[u64])->u64 {
    let mut lo=0u32;let mut hi=0u32;
    for x in xs {lo=lo.wrapping_add(*x as u32);hi=hi.wrapping_add((*x>>32) as u32);}
    pack(lo,hi)
}
fn check(a:u64,b:u64,c:u64,d:u64,e:u64) {
    assert_eq!(pair::add2(a,b),reference(&[a,b]));
    assert_eq!(pair::add3(a,b,c),reference(&[a,b,c]));
    assert_eq!(pair::add4(a,b,c,d),reference(&[a,b,c,d]));
    assert_eq!(pair::add5(a,b,c,d,e),reference(&[a,b,c,d,e]));
    macro_rules! rr {($n:literal)=> {assert_eq!(pair::rr::<$n>(a),pack((a as u32).rotate_right($n),((a>>32) as u32).rotate_right($n)));};}
    rr!(2);rr!(6);rr!(7);rr!(11);rr!(13);rr!(17);rr!(18);rr!(19);rr!(22);rr!(25);
    assert_eq!(pair::shr::<3>(a),pack((a as u32)>>3,((a>>32) as u32)>>3));
    assert_eq!(pair::shr::<10>(a),pack((a as u32)>>10,((a>>32) as u32)>>10));
}
#[test]
fn carries_and_bit_boundaries() {
    let edges=[0,1,0x7ffffffe,0x7fffffff,0x80000000,0x80000001,0xfffffffe,0xffffffff];
    for &a in &edges {for &b in &edges {for &c in &edges {for &d in &edges {
        check(pack(a,b),pack(c,d),pack(d,a),pack(b,c),u64::MAX);
    }}}}
    // Calibration: ordinary packed u64 addition MUST fail lane isolation.
    let a=pack(u32::MAX,0);let b=pack(1,0);
    assert_ne!(a.wrapping_add(b),reference(&[a,b]));
}
#[test]
fn one_million_lane_tuples() {
    let mut x=0x0e3c918ab0d4ef28u64;
    let mut next=||{x^=x<<13;x^=x>>7;x^=x<<17;x};
    for _ in 0..1_000_000 {check(next(),next(),next(),next(),next());}
}
