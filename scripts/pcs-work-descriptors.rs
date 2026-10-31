//! Read-only geometry: derive committed component dimensions through the real
//! C3 verifier/prover layout functions, without allocating witness tables.
use marith::layout::{Layout,SegId};
fn main(){
    let args:Vec<_>=std::env::args().collect();
    let a:u32=args[1].parse().unwrap();let n:u32=args[2].parse().unwrap();
    let q:u32=args[3].parse().unwrap();
    let l=Layout::new(a,30,n);let t=1u64<<n;
    let direct=|id:SegId|matches!(id,SegId::Alu|SegId::Flags|SegId::StoreCopy|SegId::LowBits|SegId::Tape|SegId::IncState);
    let mut dc=0u64;let mut vc=0u64;
    let mut components=Vec::new();
    for s in l.seg_subcubes(){let w=1u64<<s.log_len;if direct(s.id.unwrap()){dc+=w}else{vc+=w};components.push(format!("{{\"code\":{},\"log_bits\":{},\"registry_direct\":{}}}",s.id.unwrap().code(),n+s.log_len,direct(s.id.unwrap())));}
    let extra=mprove::c3::stage_extra_lens(n,q,a);
    for &(c,ln) in &extra{components.push(format!("{{\"code\":{c},\"log_bits\":{ln},\"aux\":true}}"));}
    let (ml,_,log_g)=mprove::pcs::mosaic_layout_for(a,n,&extra).unwrap();
    let exbits:u64=extra.iter().map(|&(_,ln)|1u64<<ln).sum();
    println!("{{\"a_rom\":{a},\"log_t\":{n},\"log_output_pow2\":{q},\"T\":{t},\"columns\":{},\"direct_owned_columns\":{dc},\"virtual_owned_columns\":{vc},\"segment_bits\":{},\"extra_bits\":{exbits},\"component_count\":{},\"g_log_bits\":{log_g},\"g_packed_bytes\":{},\"ligerito_log_len\":{},\"components\":[{}]}}",l.total_cols(),(dc+vc)*t,ml.n_components(),(1u64<<log_g)/8,log_g-7,components.join(","));
}
