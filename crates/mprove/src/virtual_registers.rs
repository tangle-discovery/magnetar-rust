//! Actual VS multi-query -> common-point Twist -> arithmetic-address chain.
//! All residuals are returned to the same inventory. No virtual prior is
//! returned as a commitment, and no third A1 read is duplicated here.
use crate::{address_bind::{self,AddressProof}, memwire256::{self as tw,TwistRequest,TwistStageParams,TwistStageProof},
    virtual_batch::{self,BatchProof,Component}, virtual_consumer::{Inventory,Owner}};
use marith::layout::{Layout,SegId};
use mhash::Transcript;
use mpoly::{PolyId,VirtualClaim};

pub struct RegisterProof {
    pub batch: BatchProof,
    pub twist: TwistStageProof,
    pub addresses: Vec<AddressProof>,
}

fn params(layout: &Layout) -> TwistStageParams {
    TwistStageParams{a:6,d:2,n:layout.log_t as usize,p:2,log_words:0,regs:true,
        inc_code:tw::AUX_INC_REGS,prior_row_low:false}
}
fn codes() -> Vec<u32> { [SegId::Rs1v,SegId::Rs2v,SegId::Rdv].iter().map(|s|s.code()).collect() }
fn validate(layout: &Layout, components: &[Component]) -> Result<(),String> {
    let expected=codes();
    if layout.log_t>24 || components.len()!=3 || expected.iter().any(|&id|
        components.iter().filter(|c|c.id==PolyId::Segment(id) && c.variables==layout.log_t as usize+6).count()!=1) {
        return Err("virtual register component inventory".into());
    }
    Ok(())
}
fn request(layout: &Layout, claims: &[VirtualClaim]) -> Result<TwistRequest,String> {
    let first=claims.first().ok_or("virtual register batch is empty")?;
    let n=layout.log_t as usize;
    if first.point.len()!=n+6 || claims.len()!=3 || claims.iter().any(|c|c.point!=first.point) {
        return Err("virtual register batch did not produce a common point".into());
    }
    let priors=codes().iter().map(|&id|claims.iter().find(|c|c.poly==PolyId::Segment(id))
        .map(|c|c.value).ok_or_else(||"virtual register batch missing prior".to_string())).collect::<Result<Vec<_>,_>>()?;
    Ok(TwistRequest{q:first.point[n..].to_vec(),row:first.point[..n].to_vec(),priors})
}

pub fn prove(ts: &mut Transcript, layout: &Layout, inventory: &mut Inventory,
    witness: &mspartan::WitnessBits, trace: &mmem::twist::TwistTrace) -> Result<RegisterProof,String> {
    let (components,requests)=inventory.take(Owner::Registers)?;
    validate(layout,&components)?;
    let tables=inventory.packed_tables(&components,witness)?;
    let (batch,common)=virtual_batch::prove(ts,&components,&requests,&tables)?;
    let query=request(layout,&common)?;let params=params(layout);
    let stage=tw::twist_stage_prove_at(ts,trace,&params,&[],codes(),false,&query)?;
    for c in &stage.claims {inventory.add_stage((c.code,c.point.clone(),c.value))?;}
    let mut addresses=Vec::new();
    for query in &stage.addresses {
        let (proof,claims)=address_bind::prove(layout,witness,query,ts)?;
        for claim in claims { inventory.add_stage(claim)?; }
        addresses.push(proof);
    }
    Ok(RegisterProof{batch,twist:stage.proof,addresses})
}

pub fn verify(ts: &mut Transcript, layout: &Layout, inventory: &mut Inventory,
    proof: &RegisterProof) -> Result<(),String> {
    let (components,requests)=inventory.take(Owner::Registers)?;
    validate(layout,&components)?;
    let common=virtual_batch::verify(ts,&components,&requests,&proof.batch)?;
    let query=request(layout,&common)?;
    let (claims,queries)=tw::twist_stage_verify_at(ts,&params(layout),&codes(),&proof.twist,false,&query)?;
    if queries.len()!=proof.addresses.len() {return Err("virtual register address proof inventory".into());}
    for c in claims {inventory.add_stage((c.code,c.point,c.value))?;}
    for (query,address) in queries.iter().zip(&proof.addresses) {
        for claim in address_bind::verify(layout,query,address,ts)? {inventory.add_stage(claim)?;}
    }
    Ok(())
}
