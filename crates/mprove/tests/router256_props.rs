//! Live full-width Router/state reduction and codec controls.
use mfield::{tower256::F256 as F, K};
use mhash::Transcript;
use mprove::memwire_stages256::*;
const TS: &str = "router256-properties";
fn bump() -> F { F {lo:K::ZERO,hi:K(1)} }
fn high(v:F)->bool {v.hi!=K::ZERO}
#[test]
fn state_full_width_codec_and_coordinated_claim_control() {
    let mut bits=vec![vec![0;33];8];
    bits[1][0]=1;bits[2][1]=1;bits[4][3]=1;
    let p=state_stage_prove(&mut Transcript::new(TS),&bits,5);
    assert!(p.rho.iter().copied().any(high));
    assert!(p.proof.bits.iter().copied().any(high));
    let bytes=state_stage_to_bytes(&p.proof);assert!(state_stage_from_bytes(&u32::MAX.to_le_bytes()).is_err());let decoded=state_stage_from_bytes(&bytes).unwrap();
    assert_eq!(bytes,state_stage_to_bytes(&decoded));
    state_stage_verify(&mut Transcript::new(TS),5,33,3,&decoded).unwrap();
    for i in 0..p.proof.n_messages() {let mut q=p.proof.clone();assert!(q.flip_message(i));assert!(state_stage_verify(&mut Transcript::new(TS),5,33,3,&q).is_err());}
    // These changes preserve the local packed terminal identity. They must
    // survive the codec and become DISTINCT PCS column claims, never vanish.
    let mut q=decoded.clone();q.bits[0]=q.bits[0].add(bump().mul(F::from_k(K(2))));q.bits[1]=q.bits[1].add(bump());
    let q=state_stage_from_bytes(&state_stage_to_bytes(&q)).unwrap();
    let (_,claims)=state_stage_verify(&mut Transcript::new(TS),5,33,3,&q).unwrap();
    assert_ne!(claims,p.cols,"coordinated high limbs cannot be discarded");
    assert!(state_stage_from_bytes(&bytes[..bytes.len()-1]).is_err());let mut bad=bytes.clone();bad.push(0);assert!(state_stage_from_bytes(&bad).is_err());
}
#[test]
fn shifts_full_width_all_messages_and_codec() {
    let src=[0x8000000080000001,0x123456789abcdef0,0xff00ee00dd00cc00,0x8000000000000000];
    let routes=[(1,13),(2,31),(3,63),(4,0)];
    let kinds=[mmem::router::ShiftKind::Sll,mmem::router::ShiftKind::Srl,mmem::router::ShiftKind::Sra,mmem::router::ShiftKind::Srlw];
    let lanes:Vec<_>=routes.iter().map(|&(k,m)|{let(l,h)=lanes_pub(k,m);(1u16<<l,1u16<<h)}).collect();
    let outs:Vec<_>=src.iter().zip(kinds).zip(routes).map(|((&v,k),(_,m))|mmem::router::apply_shift(k,m,v)).collect();
    let p=shift_stage_prove(&mut Transcript::new(TS),&src,&outs,&lanes,2);
    assert!(p.r_o.iter().copied().any(high));assert!(p.proof.sc.rho.iter().copied().any(high));
    let bytes=shift_stage_to_bytes(&p.proof);let decoded=shift_stage_from_bytes(&bytes).unwrap();assert_eq!(bytes,shift_stage_to_bytes(&decoded));
    shift_stage_verify(&mut Transcript::new(TS),2,&decoded).unwrap();
    for i in 0..p.proof.n_messages() {let mut q=p.proof.clone();assert!(q.flip_message(i));assert!(shift_stage_verify(&mut Transcript::new(TS),2,&q).is_err(),"message {i}");}
    let mut q=p.proof.clone();q.hlo_lanes[0]=q.hlo_lanes[0].add(bump());let q=shift_stage_from_bytes(&shift_stage_to_bytes(&q)).unwrap();assert!(shift_stage_verify(&mut Transcript::new(TS),2,&q).is_err());
    assert!(shift_stage_from_bytes(&bytes[..bytes.len()-1]).is_err());let mut bad=bytes;bad.push(0);assert!(shift_stage_from_bytes(&bad).is_err());
}
#[test]
fn stores_full_width_widths_offsets_and_codec() {
    let old=[0x123456789abcdef0;4];let src=[0xffeeddccbbaa9988;4];let width=[0,1,2,3];let low3=[[1,1,1],[0,1,1],[0,0,1],[0,0,0]];let store=[true;4];
    let w=StoreWit{old:&old,src:&src,width:&width,low3:&low3,store:&store};
    let mut ts=Transcript::new("full-width-store-points");let fq:Vec<_>=(0..6).map(|_|ts.challenge_field256(7)).collect();let fj:Vec<_>=(0..2).map(|_|ts.challenge_field256(7)).collect();
    let mut tab=vec![K::ZERO;256];
    for j in 0..4 {let off=low3[j][0] as usize+2*low3[j][1] as usize+4*low3[j][2] as usize;let bytes=1usize<<width[j];let mask=if bytes==8{u64::MAX}else{((1u64<<(bytes*8))-1)<<(8*off)};let inc=(old[j]^(src[j]<<(8*off)))&mask;for bit in 0..64{tab[64*j+bit]=K(((inc>>bit)&1)as u128);}}
    let claim=mpoly::mle_eval256(&tab,&[fq.clone(),fj.clone()].concat());
    let p=store_stage_prove(&mut Transcript::new(TS),&w,&fq,&fj,claim,2);
    assert!(p.rho.iter().copied().any(high));let bytes=store_stage_to_bytes(&p.proof);let decoded=store_stage_from_bytes(&bytes).unwrap();assert_eq!(bytes,store_stage_to_bytes(&decoded));
    store_stage_verify(&mut Transcript::new(TS),&fq,&fj,claim,2,&decoded).unwrap();
    for i in 0..p.proof.n_messages(){let mut q=p.proof.clone();assert!(q.flip_message(i));assert!(store_stage_verify(&mut Transcript::new(TS),&fq,&fj,claim,2,&q).is_err(),"message {i}");}
    let mut q=p.proof.clone();q.lb[0]=q.lb[0].add(bump());let q=store_stage_from_bytes(&store_stage_to_bytes(&q)).unwrap();assert!(store_stage_verify(&mut Transcript::new(TS),&fq,&fj,claim,2,&q).is_err());
    assert!(store_stage_from_bytes(&bytes[..bytes.len()-1]).is_err());let mut bad=bytes;bad.push(0);assert!(store_stage_from_bytes(&bad).is_err());
}
