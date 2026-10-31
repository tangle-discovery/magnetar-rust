//! Router protocol shapes over the one shared F256 implementation.
//! No field, hash or transcript primitive is duplicated here.
use crate::wire::{put_field256, put_u32, SectionReader};
use mhash::Transcript;
pub use mfield::tower256::F256 as K;
pub fn f(v: u128) -> K { K::from_k(mfield::K(v)) }
pub fn identity(v: K) -> K { v }
pub trait FieldValue { fn field(self) -> K; }
impl FieldValue for K { fn field(self) -> K { self } }
impl FieldValue for i32 { fn field(self) -> K { f(self as u128) } }
impl FieldValue for u128 { fn field(self) -> K { f(self) } }
pub fn add(a: impl FieldValue, b: impl FieldValue) -> K { a.field().add(b.field()) }
pub fn mul(a: impl FieldValue, b: impl FieldValue) -> K { a.field().mul(b.field()) }
pub fn absorb_fld(t: &mut Transcript, d: u32, v: K) { t.absorb_field256(d, v); }
pub fn absorb_flds(t: &mut Transcript, d: u32, v: &[K]) { for &x in v { absorb_fld(t,d,x); } }
pub fn challenge_fld(t: &mut Transcript, d: u32) -> K { t.challenge_field256(d) }
pub fn challenge_vec(t: &mut Transcript,d: u32,n: usize) -> Vec<K> { (0..n).map(|_| challenge_fld(t,d)).collect() }
pub fn eqv(r: &[K], i: usize) -> K { mpoly::eq_eval256(r,i as u64) }
pub fn eq_table(r: &[K]) -> Vec<K> { mpoly::eq_table256(r) }
pub fn bind_leading(v: &mut Vec<K>, r: K) { mpoly::mle_bind256(v,r); }
pub fn eval_mle(v: &[K],r: &[K]) -> K { mpoly::fold_table256(v,r) }
pub fn sample_point(j: usize) -> K { f(match j { 0=>0, 1=>1, _=>1u128 << (j+2) }) }
pub fn interpolate(ys: &[K]) -> Vec<K> {
    let n=ys.len(); let xs: Vec<_>=(0..n).map(sample_point).collect(); let mut out=vec![K::ZERO;n];
    for j in 0..n { let mut num=vec![K::ONE]; let mut den=K::ONE;
        for k in 0..n { if j==k {continue;} let mut next=vec![K::ZERO;num.len()+1];
            for (i,&c) in num.iter().enumerate() { next[i]=next[i].add(c.mul(xs[k])); next[i+1]=next[i+1].add(c); }
            num=next; den=den.mul(xs[j].add(xs[k]));
        }
        let scale=ys[j].mul(den.inv()); for (i,&c) in num.iter().enumerate() { out[i]=out[i].add(c.mul(scale)); }
    } out
}
#[derive(Clone,Debug)] pub struct TableFactor { pub id: usize, pub vars: Vec<usize>, pub vals: Vec<K> }
#[derive(Clone,Debug)] pub enum Factor { Table(TableFactor), Eq{tau: Vec<K>,first_var: usize} }
#[derive(Clone,Debug)] pub struct Product { pub factors: Vec<Factor> }
#[derive(Clone,Debug)] pub struct SumcheckInstance { pub num_vars: usize, pub claim: K, pub products: Vec<Product> }
#[derive(Clone,Debug)] pub struct RoundMsg(pub Vec<K>);
#[derive(Clone,Debug)] pub struct TableClaim { pub id: usize, pub value: K }
#[derive(Clone,Debug)] pub struct SumcheckProof { pub rounds: Vec<RoundMsg>,pub claims: Vec<TableClaim> }
#[derive(Clone,Debug)] pub struct BoundSc { pub sc: SumcheckProof,pub rho: Vec<K> }
impl BoundSc { pub fn claim(&self,id: usize)->Result<K,String> { self.sc.claims.iter().find(|c|c.id==id).map(|c|c.value).ok_or_else(||format!("claim id {id} missing")) } }
pub fn sc_verify_bound(t: &mut Transcript,d: u32,inst: &SumcheckInstance,p: &SumcheckProof)->Result<Vec<K>,String> {
    if p.rounds.len()!=inst.num_vars {return Err("round count mismatch".into());}
    let ids: std::collections::BTreeSet<_>=inst.products.iter().flat_map(|p|p.factors.iter()).filter_map(|f|match f {Factor::Table(x)=>Some(x.id),_=>None}).collect();
    if p.claims.len()!=ids.len() || p.claims.iter().map(|c|c.id).ne(ids.iter().copied()) {return Err("noncanonical table claims".into());}
    let mut value=inst.claim; let mut rho=Vec::new();
    for (v,msg) in p.rounds.iter().enumerate() {
        let degree=inst.products.iter().map(|p|p.factors.iter().filter(|f|match f {Factor::Table(x)=>x.vars.contains(&v),Factor::Eq{tau,first_var}=>(*first_var..first_var+tau.len()).contains(&v)}).count()).max().unwrap_or(0);
        if msg.0.is_empty() || msg.0.len()>degree+1 {return Err("round degree out of bounds".into());}
        let eval=|x: K| msg.0.iter().rev().fold(K::ZERO,|a,&c|a.mul(x).add(c));
        if msg.0[0].add(eval(K::ONE))!=value {return Err("round does not telescope".into());}
        absorb_flds(t,d,&msg.0); let r=challenge_fld(t,d); value=eval(r); rho.push(r);
    }
    let mut total=K::ZERO;
    for prod in &inst.products { let mut term=K::ONE; for fac in &prod.factors {
        term=term.mul(match fac {Factor::Table(x)=>p.claims.iter().find(|c|c.id==x.id).unwrap().value,Factor::Eq{tau,first_var}=>mpoly::eq_points256(tau,&rho[*first_var..first_var+tau.len()])});
    } total=total.add(term); }
    if total!=value {return Err("final product does not match carried sum".into());}
    for c in &p.claims {t.absorb_u32(d,c.id as u32);absorb_fld(t,d,c.value);} Ok(rho)
}
pub fn put_sc(b:&mut Vec<u8>,p:&BoundSc) {
    put_u32(b,p.sc.rounds.len() as u32);for r in &p.sc.rounds {put_u32(b,r.0.len() as u32);for &v in &r.0 {put_field256(b,v);}}
    put_u32(b,p.sc.claims.len() as u32);for c in &p.sc.claims {put_u32(b,c.id as u32);put_field256(b,c.value);}
    put_u32(b,p.rho.len() as u32);for &v in &p.rho {put_field256(b,v);}
}
pub fn get_sc(r:&mut SectionReader)->Result<BoundSc,String> {
    let nr=r.u32().map_err(|e|e.to_string())? as usize;
    if nr>64 {return Err("too many router rounds".into());} let mut rounds=Vec::new();
    for _ in 0..nr {let n=r.u32().map_err(|e|e.to_string())? as usize;if n>10 {return Err("router degree exceeds limit".into());}rounds.push(RoundMsg(r.fields256(n).map_err(|e|e.to_string())?));}
    let nc=r.u32().map_err(|e|e.to_string())? as usize;if nc>16 {return Err("too many router claims".into());}let mut claims=Vec::new();
    for _ in 0..nc {let id=r.u32().map_err(|e|e.to_string())? as usize;let value=r.field256().map_err(|e|e.to_string())?;claims.push(TableClaim{id,value});}
    let n=r.u32().map_err(|e|e.to_string())? as usize;if n!=nr {return Err("router rho dimensions".into());}let rho=r.fields256(n).map_err(|e|e.to_string())?;
    Ok(BoundSc{sc:SumcheckProof{rounds,claims},rho})
}
