//! Diagnostic-only reduction of a requested, uncommitted Fetch endpoint.
//! This is not installed in C3. Reuses the shared field/transcript/sumcheck.
use mfield::{K, tower256::F256};
use mhash::{dom, transcript::Transcript};
use mprove::memstages::{self as sh, FacKind, Factor, ScSpec, ScProof};
use msumcheck::CFactor;
use std::sync::Arc;
pub type Claim=(u32,Vec<F256>,F256);

fn weights(point:&[F256])->Vec<F256> {
    (0..1usize<<point.len()).map(|i| point.iter().enumerate().fold(F256::ONE,|w,(j,r)| {
        w * if i>>j&1==1 {*r} else {F256::ONE+*r}
    })).collect()
}
fn eq(p:&[F256],r:&[F256])->F256 {
    p.iter().zip(r).fold(F256::ONE,|s,(x,y)|s*(F256::ONE+*x+*y))
}
fn bind(ts:&mut Transcript,lt:usize,la:usize,lw:usize,point:&[F256],value:F256){
    ts.absorb_bytes(dom::SHOUT,b"shout-d-diagnostic-fetch-endpoint-v1");
    for x in [lt,la,lw] {ts.absorb_u32(dom::SHOUT,x as u32);}
    for &r in point {ts.absorb_field256(dom::SHOUT,r);}
    ts.absorb_field256(dom::SHOUT,value);
}
fn kinds(lt:usize,la:usize,lw:usize)->Vec<Vec<FacKind>> {
    let n=lt+la+lw;
    vec![vec![FacKind::Derived((0..lt).collect()),FacKind::Derived((lt+la..n).collect()),
        FacKind::Base(sh::AUX_OHF,(0..lt+la).collect()),FacKind::Base(999,(lt..n).collect())],
        vec![FacKind::Derived(vec![]),FacKind::Derived((0..n).collect())]]
}
pub fn prove(lt:usize,la:usize,lw:usize,point:&[F256],value:F256,support:&[u64],rom:&[u8],
             ts:&mut Transcript)->ScProof {
    assert_eq!(point.len(),lt+lw); assert_eq!(rom.len(),1usize<<(la+lw));
    bind(ts,lt,la,lw,point,value);
    let n=lt+la+lw; let ks=kinds(lt,la,lw);
    let fs=vec![vec![CFactor::Tab{src:Arc::new(weights(&point[lw..])),pos:(0..lt).collect()},
        CFactor::Tab{src:Arc::new(weights(&point[..lw])),pos:(lt+la..n).collect()},
        CFactor::sparse8(support.to_vec(),(0..lt+la).collect()), CFactor::tab8(rom,(lt..n).collect())],
        vec![CFactor::Const{v:value},CFactor::sparse8(vec![0],(0..n).collect())]];
    let products:Vec<Vec<Factor>>=ks.into_iter().zip(fs).map(|(k,f)|k.into_iter().zip(f).map(|(kind,cf)|Factor{kind,cf}).collect()).collect();
    let s=ScSpec{num_vars:n,claim:K::ZERO,domv:dom::SHOUT,products,public_tabs:vec![],drivers:vec![]};
    sh::sc_prove(&s,None,ts).0
}
pub fn verify(lt:usize,la:usize,lw:usize,point:&[F256],value:F256,p:&ScProof,
              ts:&mut Transcript)->Result<Vec<Claim>,String>{
    if point.len()!=lt+lw {return Err("diagnostic endpoint dimension".into());}
    bind(ts,lt,la,lw,point,value);
    let n=lt+la+lw;
    let (rho,claims)=sh::sc_verify(&kinds(lt,la,lw),n,0,F256::ZERO,dom::SHOUT,&[],p,ts,None)?;
    let delta=rho.iter().fold(F256::ONE,|s,x|s*(F256::ONE+*x));
    if p.finals[0]!=eq(&point[lw..],&rho[..lt]) || p.finals[1]!=eq(&point[..lw],&rho[lt+la..])
        || p.finals[4]!=value || p.finals[5]!=delta {return Err("diagnostic endpoint public factor".into());}
    Ok(claims)
}
