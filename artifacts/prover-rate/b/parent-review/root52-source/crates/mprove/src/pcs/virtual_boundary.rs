//! Direct-only C3 packing and exact located residuals, using canonical PCS
//! batching/ring-switch/joint-evaluation functions. Intended as pcs submodule.
use super::*;
use crate::virtual_discharge as vd;
use mpcs::evalarg::total::{self as joint, ProverInput, Statement};

pub fn layout_for(a: u32, n: u32, extra: &[(u32, usize)])
    -> Result<(MosaicLayout, Vec<u32>, usize), String> {
    let layout = marith::layout::Layout::new(a, 30, n);
    let scs = vd::direct_witness_subcubes(&layout);
    let mut lens: Vec<_> = scs.iter().map(|s| n as usize + s.log_len as usize).collect();
    let mut codes: Vec<_> = scs.iter().map(|s| s.id.unwrap().code()).collect();
    for &(code, len) in extra {
        if code < 100 || len > 54 { return Err("direct PCS auxiliary inventory".into()); }
        codes.push(code); lens.push(len);
    }
    // Use the canonical public packing rule, with at least the PCS minimum.
    let ml = MosaicLayout::new(&lens)?;
    let l = ml.l().max(PACK_VARS + 6);
    let ml = MosaicLayout::with_log_len(&lens, l)?;
    Ok((ml, codes, l))
}
pub fn geometry(a: u32, n: u32, extra: &[(u32, usize)]) -> Result<Vec<vd::CommittedGeometry>, String> {
    let layout = marith::layout::Layout::new(a,30,n);
    let mut g = vd::direct_witness_geometry(&layout);
    for &(code, variables) in extra {
        if code < 100 { return Err("virtual segment hidden as auxiliary code".into()); }
        g.push(vd::CommittedGeometry { poly: PolyId::Aux(code), variables, witness_subcube: None });
    }
    let mut ids = std::collections::HashSet::new();
    for x in &g {
        // Every actual component must have a unique public source identity.
        let location = x.witness_subcube.map(|s| (s.start,s.log_columns));
        if !ids.insert((format!("{:?}", x.poly), x.variables, location)) {
            return Err("duplicate direct PCS public component".into());
        }
    }
    Ok(g)
}
pub fn prepare(w: &mspartan::WitnessBits, a: u32, n: u32, extra: Vec<(u32, ExtraTab)>) -> Result<PreparedPcs,String> {
    let lens: Vec<_> = extra.iter().map(|(c,t)| (*c,t.log_len())).collect();
    geometry(a,n,&lens)?;
    let (ml,codes,l) = layout_for(a,n,&lens)?;
    let scs = vd::direct_witness_subcubes(&marith::layout::Layout::new(a,30,n));
    let (g, built_codes) = build_g_selected(w,a,n,extra,&ml,scs)?;
    if codes != built_codes { return Err("direct PCS source selection differs from public inventory".into()); }
    let comp_lens = (0..ml.n_components()).map(|i| ml.log_len(i)).collect();
    let params = params_for_log_len((l-PACK_VARS) as u32);
    let (cm_g,matrix) = mpcs::commit::commit(&g,&params);
    Ok(PreparedPcs { cm_g,g,matrix,ml,codes,comp_lens,params,log_t:n })
}

/// Key claims are separated without modifying their points or values.
pub fn split(claims: Vec<vd::LocatedClaim>) -> Result<(Vec<vd::LocatedClaim>,Vec<(Vec<F256>,F256)>,Vec<(Vec<F256>,F256)>),String> {
    let (mut witness,mut rom,mut ram) = (Vec::new(),Vec::new(),Vec::new());
    for c in claims {
        match c.claim.poly {
            PolyId::Rom(0) => rom.push((c.claim.point,c.claim.value)),
            PolyId::Ram0 => ram.push((c.claim.point,c.claim.value)),
            PolyId::Aux(_) | PolyId::Segment(_) => witness.push(c),
            _ => return Err("unexpected terminal source".into()),
        }
    }
    Ok((witness,rom,ram))
}
fn absorb(tr: &mut Transcript, claims: &[(usize,Vec<F256>,F256)]) {
    for (i,p,v) in claims {
        tr.absorb_u32(dom::MOSAIC,*i as u32);
        for &x in p { tr.absorb_field256(dom::MOSAIC,x); }
        tr.absorb_field256(dom::MOSAIC,*v);
    }
}
fn resolved(a:u32,n:u32,extra:&[(u32,usize)],claims:&[vd::LocatedClaim]) -> Result<Vec<(usize,Vec<F256>,F256)>,String> {
    let mut out = vd::resolve_final_residuals(&marith::layout::Layout::new(a,30,n),claims,&geometry(a,n,extra)?)?;
    canonicalize(&mut out);
    Ok(out)
}
pub fn open(prepared: PreparedPcs,a:u32,n:u32,extra:&[(u32,usize)],claims:&[vd::LocatedClaim],
    rom: total::ProgramTable<'_>,ram: total::ProgramTable<'_>,tr:&mut Transcript) -> Result<total::TotalPcsProof,String> {
    let claims = resolved(a,n,extra,claims)?;
    let PreparedPcs {cm_g,g,matrix,ml,params,..}=prepared;
    absorb(tr,&claims);
    let batch=mosaic_prove_batch_packed(tr,&ml,&g,&claims);
    let (rs,point,value)=prove_ringswitch_with_eval_packed(tr,&g,&batch.r_G,batch.v_G);
    let wi=ProverInput { statement:Statement {label:total::WITNESS,params,root:cm_g,point,value},table:g,matrix };
    let witness=total::WitnessReduction {cm_g,batch,rs};
    let (rom,ri)=total::reduce_program_table(total::ROM,rom,tr)?;
    let (ram0,ai)=total::reduce_program_table(total::RAM0,ram,tr)?;
    let evaluation=joint::open(vec![wi,ri,ai],tr)?;
    Ok(total::TotalPcsProof {witness,rom,ram0,evaluation})
}
pub fn shapes(a:u32,n:u32,extra:&[(u32,usize)],rn:u32,an:u32)->Result<Vec<Statement>,String>{
    let (_,_,l)=layout_for(a,n,extra)?;
    if !(6..=mpcs::params::MAX_LOG_LEN).contains(&rn)||!(6..=mpcs::params::MAX_LOG_LEN).contains(&an){return Err("static PCS geometry".into());}
    Ok([params_for_log_len((l-PACK_VARS)as u32),params_for_log_len_lagrange(rn),params_for_log_len_lagrange(an)]
        .into_iter().enumerate().map(|(i,params)|{
            let n=(params.dims[0].0+params.dims[0].1)as usize;
            Statement{label:i as u32,params,root:[0;32],point:vec![F256::ZERO;n],value:F256::ZERO}
        }).collect())
}
pub fn query_budget(ss:&[Statement])->Result<usize,String>{
    let terminal=joint::terminal_params(ss)?;
    let mut levels=mpcs::params::partial_levels(&terminal);
    for s in ss {
        if s.params.queries!=terminal.queries||s.params.log_inv_rate!=terminal.log_inv_rate{return Err("joint query regime".into());}
        if (s.params.queries as u64)<(1u64<<(s.params.dims[0].0+s.params.log_inv_rate)){levels+=1;}
    }
    if mpcs::params::rs_proximity_units(levels,terminal.queries,terminal.log_inv_rate)>256.0{return Err("joint query budget exceeds 2^-120".into());}
    Ok(levels)
}
pub fn verify(a:u32,n:u32,extra:&[(u32,usize)],claims:&[vd::LocatedClaim],
    rom:total::ProgramClaims<'_>,ram:total::ProgramClaims<'_>,p:&total::TotalPcsProof,tr:&mut Transcript)->Result<(),String>{
    let ss=shapes(a,n,extra,rom.params_log_len,ram.params_log_len)?;query_budget(&ss)?;
    let (ml,_,l)=layout_for(a,n,extra)?;
    let claims=resolved(a,n,extra,claims)?;absorb(tr,&claims);
    let rg=mosaic_verify_batch(tr,&ml,&claims,&p.witness.batch.round_msgs,p.witness.batch.v_G)?;
    if rg!=p.witness.batch.r_G{return Err("direct PCS echoed point mismatch".into());}
    let(point,value)=check_ringswitch(tr,&rg,p.witness.batch.v_G,&p.witness.rs)?;
    let w=Statement{label:total::WITNESS,params:params_for_log_len((l-PACK_VARS)as u32),root:p.witness.cm_g,point,value};
    let r=total::verify_program_table(total::ROM,rom,&p.rom,tr)?;
    let a=total::verify_program_table(total::RAM0,ram,&p.ram0,tr)?;
    if !joint::verify(&[w,r,a],&p.evaluation,tr){return Err("joint direct PCS evaluation rejected".into());}Ok(())
}
