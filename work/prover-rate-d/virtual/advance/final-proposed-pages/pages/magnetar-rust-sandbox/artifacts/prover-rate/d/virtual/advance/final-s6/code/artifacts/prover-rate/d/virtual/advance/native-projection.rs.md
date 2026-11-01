```rust
//! Native C3domainv4 exact-VS replay plus a lower VS -> consumers -> PCS
//! scenario whose commitment contains ZERO Pc/Rdv/RamWa/StateIn/Out/RamWv values.
//! Every other virtual segment remains committed; no full C3 activation.
use marith::layout::{Layout, SegId};
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mpoly::{PolyId, VirtualClaim};
use mprove::{c3, protocol3, Vk};
#[path="pcs-adapter.rs"] mod pcs;
use mspartan::projection_consumer::{Projection,ProjectionInputs,ProjectionProof};
use mspartan::consumer::{ConsumerPlan, PrefixState, SegmentRoute};
use mspartan::store_consumer::StoreInputs;
use mspartan::WitnessBits;
use msumcheck::BitTab;
use std::sync::Arc;
include!("root-registry.rs");

fn direct_table(sys: &protocol3::VsSystem, base: usize, width: usize) -> Arc<BitTab> {
    let rows=1usize << sys.log_t;
    let mut out=BitTab::zeroed(width*rows);
    for j in 0..rows { for b in 0..width {
        if sys.w_rows.bit(j,base+b)==1 { out.set_bit(b+j*width); }
    }}
    Arc::new(out)
}
fn store_data(sys: &protocol3::VsSystem, layout: &Layout) -> StoreInputs {
    StoreInputs {
        source: direct_table(sys,layout.col_base(SegId::StoreCopy) as usize,128),
        low:std::array::from_fn(|b| direct_table(sys,layout.col_base(SegId::LowBits) as usize+b,1)),
        enable:direct_table(sys,layout.col_base(SegId::Flags) as usize+14,1),
    }
}
fn check_leaves(sys: &protocol3::VsSystem, layout: &Layout, leaves: &[VirtualClaim]) {
    let n=sys.log_t as usize;
    for leaf in leaves {
        let code=match leaf.poly { PolyId::Segment(c)=>c,_=>panic!("nonsegment leaf") };
        let cubes:Vec<_>=layout.seg_subcubes().into_iter().filter(|c| c.id.unwrap().code()==code && c.log_len as usize+n==leaf.point.len()).collect();
        assert_eq!(cubes.len(),1,"ambiguous residual subcube");
        let cube=cubes[0]; let width=1usize << cube.log_len;
        let data=direct_table(sys,cube.start as usize,width);
        let table:Vec<_>=data.to_bytes().iter().map(|b| K(*b as u128)).collect();
        let pt:Vec<_>=leaf.point[n..].iter().chain(&leaf.point[..n]).copied().collect();
        assert_eq!(leaf.value,mpoly::mle_eval256(&table,&pt));
    }
}
fn projection_spec(code:u32,vk:&Vk,layout:&Layout)->Projection {
    if code==SegId::Pc.code(){virtual_pc_spec(vk,layout).unwrap()}
    else if code==SegId::RamWa.code(){virtual_ram_address_spec(layout).unwrap()}
    else{assert_eq!(code,SegId::Rdv.code());virtual_rdv_spec(layout).unwrap()}
}
fn projection_data(sys:&protocol3::VsSystem,layout:&Layout,code:u32)->ProjectionInputs {
    if code==SegId::Pc.code(){
        ProjectionInputs{source:direct_table(sys,layout.col_base(SegId::IncState) as usize,layout.alloc_width(SegId::IncState) as usize),gate:None}
    }else{
        let first=layout.col_base(SegId::Alu)+if code==SegId::RamWa.code(){marith::visa::alu_bits::SUM as u64+3}else{marith::visa::alu_bits::OUT as u64};
        let c=layout.seg_subcubes().into_iter().find(|c|c.id==Some(SegId::Alu)&&first>=c.start&&first<c.start+(1u64<<c.log_len)).unwrap();
        ProjectionInputs{source:direct_table(sys,c.start as usize,1usize<<c.log_len),
            gate:Some(direct_table(sys,layout.col_base(SegId::Flags) as usize+if code==SegId::RamWa.code(){14}else{15},1))}
    }
}
fn check_receipt(sys:&protocol3::VsSystem,layout:&Layout,r:&mspartan::consumer::ReductionReceipt){
    if let Some(leaves)=r.projection_residuals(){for (target,leaf) in leaves {
        let base=(target.suffix<<target.log_len) as usize;
        let table=direct_table(sys,base,1usize<<target.log_len);
        let values:Vec<_>=table.to_bytes().iter().map(|&b|K(b as u128)).collect();
        let n=sys.log_t as usize;let point:Vec<_>=leaf.point[n..].iter().chain(&leaf.point[..n]).copied().collect();
        assert_eq!(leaf.value,mpoly::mle_eval256(&values,&point));
    }}else{check_leaves(sys,layout,r.outputs());}
}
fn residuals(r:&mspartan::consumer::ReductionReceipt,layout:&Layout)->Vec<(u32,Vec<F256>,F256)>{
    if r.projection_residuals().is_some(){virtual_projection_residuals(r,layout).unwrap()}
    else{virtual_store_residuals(r,layout.log_t).unwrap()}
}
// Bind the actual no-extra diagnostic PCS geometry, in addition to the
// inherited C3 statement. This is distinct from production stage geometry.
fn lower_start(vk:&Vk,input:&[u8;32],output:&[u8],n:u32,retired:u32,requested:u32,cm:&[u8;32])->Transcript{
    let mut ts=Transcript::new("Magnetar/partial-virtual-projection-native/v2");
    c3::bind_c3_statement(&mut ts,vk,input,output,n,retired,requested,cm).unwrap();
    let (ml,codes,l)=pcs::mosaic_layout_for(vk.log_rows_rom,n,&[]).unwrap();
    let p=mpcs::params::params_for_log_len((l-mpcs::ringswitch::PACK_VARS) as u32);
    let mut bytes=Vec::new();
    for v in [n,l as u32,mpcs::ringswitch::PACK_VARS as u32,p.queries as u32,p.log_inv_rate,p.dims.len() as u32]{bytes.extend_from_slice(&v.to_le_bytes());}
    bytes.extend_from_slice(&match p.basis{mpcs::rs::PcsBasis::Tensor=>0u32,mpcs::rs::PcsBasis::Lagrange=>1u32}.to_le_bytes());
    for (mu,nu) in p.dims{bytes.extend_from_slice(&mu.to_le_bytes());bytes.extend_from_slice(&nu.to_le_bytes());}
    bytes.extend_from_slice(&(codes.len() as u32).to_le_bytes());
    for (i,code) in codes.iter().enumerate(){bytes.extend_from_slice(&code.to_le_bytes());bytes.extend_from_slice(&(ml.log_len(i) as u32).to_le_bytes());bytes.extend_from_slice(&ml.suffix(i).to_le_bytes());}
    ts.absorb_bytes(dom::PCS,b"partial-virtual-actual-pcs-geometry-v2");ts.absorb_bytes(dom::PCS,&bytes);
    ts
}
fn write_statements(path:&str,layout:&Layout,root:&[u8;32],claims:&[(u32,Vec<F256>,F256)]){
    let (ml,codes,l)=pcs::mosaic_layout_for(layout.a_rom,layout.log_t,&[]).unwrap();
    let params=mpcs::params::params_for_log_len((l-mpcs::ringswitch::PACK_VARS) as u32);
    let basis=match params.basis{mpcs::rs::PcsBasis::Tensor=>"Tensor",mpcs::rs::PcsBasis::Lagrange=>"Lagrange"};
    let dims=params.dims.iter().map(|(mu,nu)|format!("[{},{}]",mu,nu)).collect::<Vec<_>>().join(",");
    let mut statements=Vec::new();
    for (label,point,value) in claims{
        let matches:Vec<_>=codes.iter().enumerate().filter(|(i,code)|
            if label&0x80000000!=0{*i==(label&0x7fffffff) as usize}else{**code==*label&&ml.log_len(*i)==point.len()}).collect();
        assert_eq!(matches.len(),1);let index=matches[0].0;
        let cube=layout.seg_subcubes()[index];
        let mut full=point.clone();full.extend((0..ml.suffix_len(index)).map(|b|F256::from_k(K(((ml.suffix(index)>>b)&1) as u128))));
        let points=full.iter().map(|v|format!("\"{}\"",mprove::audit::hex(&v.canonical_bytes()))).collect::<Vec<_>>().join(",");
        statements.push(format!("{{\"label\":{{\"segment_code\":{},\"component_index\":{},\"column_log_width\":{},\"column_suffix\":{}}},\"params\":{{\"bit_log_len\":{},\"packed_log_len\":{},\"pack_vars\":{},\"queries\":{},\"log_inv_rate\":{},\"basis\":\"{}\",\"dims\":[{}]}},\"root\":\"{}\",\"point\":[{}],\"value\":\"{}\"}}",
            cube.id.unwrap().code(),index,cube.log_len,cube.start>>cube.log_len,l,l-mpcs::ringswitch::PACK_VARS,mpcs::ringswitch::PACK_VARS,
            params.queries,params.log_inv_rate,basis,dims,mprove::audit::hex(root),points,mprove::audit::hex(&value.canonical_bytes())));
    }
    std::fs::write(path,format!("{{\"scope\":\"bit-G residuals require existing Mosaic batching and ring switching before Ligerito; root is the packed G commitment\",\"statements\":[{}]}}\n",statements.join(","))).unwrap();
}
enum SavedConsumer {
    Store(mspartan::store_consumer::StoreProof),
    Prefix(PrefixState,mspartan::consumer::PrefixProof),
    Projection(Projection,ProjectionProof),
}
fn main() {
    let args:Vec<_>=std::env::args().collect(); assert_eq!(args.len(),6);
    if args[1]=="--verify-lower" { verify_lower(&args); return; }
    let prog=mvm::elf::load(&std::fs::read(&args[1]).unwrap()).unwrap();
    let seed:[u8;32]=std::fs::read(&args[2]).unwrap().try_into().unwrap();
    let vk=Vk::from_bytes(&std::fs::read(&args[3]).unwrap()).unwrap();
    let bytes=std::fs::read(&args[4]).unwrap(); let mut native=c3::c3_from_bytes(&bytes).unwrap();
    let public=mprove::PublicJson::from_json(&std::fs::read_to_string(&args[5]).unwrap()).unwrap();
    native.output=(0..public.output_hex.len()).step_by(2).map(|i|u8::from_str_radix(&public.output_hex[i..i+2],16).unwrap()).collect();
    c3::verify_c3_for_cycles(&vk,&seed,&native.output,&bytes,native.requested_cycles as u64).unwrap();
    let sys=protocol3::build_vs(&prog,&seed,native.requested_cycles as u64).unwrap();
    let layout=Layout::new(sys.a_rom,30,sys.log_t); let n=sys.log_t as usize;
    let store=virtual_store_spec(&layout).unwrap(); let data=store_data(&sys,&layout);
    let replay=|| {
        let mut ts=Transcript::new(c3::C3_TRANSCRIPT);
        c3::bind_c3_statement(&mut ts,&vk,&seed,&native.output,sys.log_t,native.retired,
            native.requested_cycles,native.mosaic_section[..32].try_into().unwrap()).unwrap();
        let vs=protocol3::vs_proof_from_bytes(&native.vs_section).unwrap();
        let claims=protocol3::verify_vs(sys.a_rom,sys.log_t,&seed,&vs,&mut ts).unwrap();
        (ts,claims)
    };
    let (mut tp,claims)=replay(); let (mut tv,verifier_claims)=replay();
    let slot=claims.iter().position(|c|c.poly==PolyId::Segment(SegId::RamWv.code())).unwrap();
    let proof=store.prove(&claims[slot],&data,&mut tp).unwrap();
    let payload=store.encode(&proof).unwrap();
    let proof=store.decode(&payload).unwrap();
    let checked=store.verify(&verifier_claims[slot],&proof,&mut tv).unwrap();
    check_leaves(&sys,&layout,checked.outputs());
    assert_eq!(tp.challenge_field256(dom::PCS),tv.challenge_field256(dom::PCS));
    let mut bad=claims[slot].clone(); bad.value=bad.value+F256::ONE;
    let (mut tv,_)=replay(); assert!(store.verify(&bad,&proof,&mut tv).is_err());
    println!("C3_V4_EXACT_STORE_REPLAY_PASS log_t={} payload_bytes={} leaves={}",n,payload.len(),checked.outputs().len());
    std::fs::write(format!("{}.store-consumer",args[4]),payload).unwrap();

    for id in [SegId::Pc,SegId::RamWa,SegId::Rdv] {
        let (mut tp,claims)=replay();let (mut tv,verified)=replay();
        let c=claims.iter().position(|c|c.poly==PolyId::Segment(id.code())).unwrap();
        let spec=projection_spec(id.code(),&vk,&layout);let data=projection_data(&sys,&layout,id.code());
        let p=spec.prove(&claims[c],&data,&mut tp).unwrap();let payload=spec.encode(&p).unwrap();
        let r=spec.verify(&verified[c],&spec.decode(&payload).unwrap(),&mut tv).unwrap();check_receipt(&sys,&layout,&r);
        assert_eq!(tp.challenge_field256(dom::PCS),tv.challenge_field256(dom::PCS));
        println!("C3_V4_EXACT_PROJECTION_REPLAY_PASS segment={} payload_bytes={} leaves={}",id.name(),payload.len(),r.outputs().len());
        std::fs::write(format!("{}.{}-consumer",args[4],id.name()),payload).unwrap();
    }
    // Eliminate all six covered virtual VALUE tables from the committed
    // witness before any challenges. Their allocated slots contain zeros.
    let covered=[SegId::Pc,SegId::RamWa,SegId::Rdv,SegId::RamWv,SegId::StateIn,SegId::StateOut];
    let mut rows=vec![vec![0u8;sys.w_rows.w_vars()];sys.w_rows.rows()];
    let mut erased_ones=0;
    for j in 0..rows.len() { for c in 0..rows[j].len() {
        let erased=covered.iter().any(|&s| c>=layout.col_base(s) as usize && c<(layout.col_base(s)+layout.alloc_width(s) as u64) as usize);
        let bit=sys.w_rows.bit(j,c);
        if erased { erased_ones+=bit as usize; } else { rows[j][c]=bit; }
    }}
    assert!(erased_ones>0);
    let projected=WitnessBits::from_bits(&rows,sys.w_rows.w_vars()); drop(rows);
    let prepared=pcs::prepare_pcs(&projected,sys.a_rom,sys.log_t,vec![]).unwrap();
    let cm=prepared.cm_g;
    let start=|| {
        lower_start(&vk,&seed,&native.output,sys.log_t,native.retired,native.requested_cycles,&cm)
    };
    let mut tp=start();
    let (vs,_)=protocol3::prove_vs(&sys,&seed,&mut tp).unwrap();
    let mut tv=start(); let claims=protocol3::verify_vs(sys.a_rom,sys.log_t,&seed,&vs,&mut tv).unwrap();
    let mut routes=vec![]; let mut receipts=vec![]; let mut saved=vec![];
    for (slot,c) in claims.iter().enumerate() {
        match c.poly {
            PolyId::Segment(code) if code==SegId::Pc.code() || code==SegId::RamWa.code() || code==SegId::Rdv.code() => {
                let spec=projection_spec(code,&vk,&layout);
                let p=spec.prove(c,&projection_data(&sys,&layout,code),&mut tp).unwrap();
                let r=spec.verify(c,&spec.decode(&spec.encode(&p).unwrap()).unwrap(),&mut tv).unwrap();
                check_receipt(&sys,&layout,&r);
                saved.push((slot,SavedConsumer::Projection(spec.clone(),p)));
                receipts.push((slot,r));routes.push(SegmentRoute::Projection(spec));
            },
            PolyId::Segment(code) if code==SegId::RamWv.code() => {
                let proof=store.prove(c,&data,&mut tp).unwrap();
                let bytes=store.encode(&proof).unwrap();
                let receipt=store.verify(c,&store.decode(&bytes).unwrap(),&mut tv).unwrap();
                check_leaves(&sys,&layout,receipt.outputs());
                saved.push((slot,SavedConsumer::Store(proof)));
                receipts.push((slot,receipt)); routes.push(SegmentRoute::Store(store.clone()));
            },
            PolyId::Segment(code) if code==SegId::StateIn.code() || code==SegId::StateOut.code() => {
                let width=layout.alloc_width(SegId::IncState) as usize;
                let initial=(0..width).map(|b|if b<sys.a_rom as usize {((vk.entry_micro_pc >> b)&1) as u8} else {0}).collect();
                let spec=PrefixState::new(c.poly,PolyId::Segment(SegId::IncState.code()),n,width.trailing_zeros() as usize,
                    initial,code==SegId::StateOut.code()).unwrap();
                let proof=spec.prove(c,direct_table(&sys,layout.col_base(SegId::IncState) as usize,width),&mut tp).unwrap();
                let receipt=spec.verify(c,&proof,&mut tv).unwrap();
                check_leaves(&sys,&layout,receipt.outputs());
                saved.push((slot,SavedConsumer::Prefix(spec.clone(),proof)));
                receipts.push((slot,receipt)); routes.push(SegmentRoute::PrefixState(spec));
            },
            _=>routes.push(SegmentRoute::Direct),
        }
    }
    let plan=ConsumerPlan::new(&sys.seg,n,routes).unwrap();
    let pending=plan.resolve(&claims,&receipts).unwrap();
    assert_eq!(pending.consumer_outputs.len(),14);
    // Only residual committed claims reach PCS. No erased virtual claim is
    // passed to this PCS; its zero slots cannot authenticate the VS values.
    let mut residuals=vec![];
    for (_,r) in &receipts { residuals.extend(self::residuals(r,&layout)); }
    let checkpoint=|| {
        let mut ts=start();
        let exact=protocol3::verify_vs(sys.a_rom,sys.log_t,&seed,&vs,&mut ts).unwrap();
        for (slot,p) in &saved {
            match p {
                SavedConsumer::Projection(s,p)=>{s.verify(&exact[*slot],p,&mut ts).unwrap();},
                SavedConsumer::Store(p) => { store.verify(&exact[*slot],p,&mut ts).unwrap(); },
                SavedConsumer::Prefix(s,p) => { s.verify(&exact[*slot],p,&mut ts).unwrap(); },
            }
        }
        ts
    };
    write_statements(&format!("{}.residual-statements.json",args[4]),&layout,&cm,&residuals);
    let pcs=pcs::open_prepared_pcs(prepared,&pending.direct,&residuals,&mut tp).unwrap();
    std::fs::write(format!("{}.lower-vs",args[4]),protocol3::vs_proof_to_bytes(&vs)).unwrap();
    std::fs::write(format!("{}.lower-pcs",args[4]),pcs::pcs_proof_to_bytes(&pcs,sys.log_t,sys.a_rom,&[])).unwrap();
    let mut encoded=Vec::new();
    for (_,saved) in &saved {
        let payload=match saved { SavedConsumer::Store(p)=>store.encode(p).unwrap(),SavedConsumer::Prefix(s,p)=>s.encode(p).unwrap(),SavedConsumer::Projection(s,p)=>s.encode(p).unwrap() };
        encoded.extend_from_slice(&(payload.len() as u32).to_le_bytes()); encoded.extend(payload);
    }
    std::fs::write(format!("{}.lower-consumers",args[4]),encoded).unwrap();
    pcs::verify_pcs_after_commit(sys.a_rom,sys.log_t,&[],&pending.direct,&residuals,&pcs,&mut tv).unwrap();
    assert_eq!(tp.challenge_field256(dom::PCS),tv.challenge_field256(dom::PCS));
    for i in 0..residuals.len() {
        let mut bad=residuals.clone(); bad[i].2=bad[i].2+F256::ONE;
        assert!(pcs::verify_pcs_after_commit(sys.a_rom,sys.log_t,&[],&pending.direct,&bad,&pcs,&mut checkpoint()).is_err());
    }
    let exact_indices:Vec<_>=residuals.iter().enumerate().filter(|(_,r)|r.0&0x80000000!=0).map(|(i,_)|i).collect();
    for i in &exact_indices {
        let mut wrong=residuals.clone();wrong[*i].0^=1;
        assert!(pcs::verify_pcs_after_commit(sys.a_rom,sys.log_t,&[],&pending.direct,&wrong,&pcs,&mut checkpoint()).is_err());
        let mut wrong=residuals.clone();wrong[*i].1[0]=wrong[*i].1[0]+F256::ONE;
        assert!(pcs::verify_pcs_after_commit(sys.a_rom,sys.log_t,&[],&pending.direct,&wrong,&pcs,&mut checkpoint()).is_err());
    }
    println!("EXACT_RESIDUAL_COMPONENT_AND_POINT_CHANGES_REJECT count={}",exact_indices.len());
    let mut badroot=start(); badroot.absorb_bytes(dom::PCS,b"changed verifier-owned root");
    assert!(protocol3::verify_vs(sys.a_rom,sys.log_t,&seed,&vs,&mut badroot).is_err());
    let full=virtual_consumer_plan(&vk,&layout).unwrap();
    assert!(matches!(full.resolve(&claims,&receipts),Err(mspartan::consumer::ConsumerError::MissingConsumer(1))));
    println!("PARTIAL_UNCOMMITTED_PCS_PASS covered=Pc,RamWa,Rdv,RamWv,StateIn,StateOut erased_ones={} leaves=14 all_leaf_changes_reject=14",erased_ones);
    println!("FULL_VIRTUAL_COVERAGE=MissingConsumer(1); all other virtual commitments retained; established_bits=0");
}


// Program-free replay: this branch opens no ELF, builds no execution and
// receives no witness. The original C3 header supplies only its public shape.
fn verify_lower(args: &[String]) {
    let input:[u8;32]=std::fs::read(&args[2]).unwrap().try_into().unwrap();
    let vk=Vk::from_bytes(&std::fs::read(&args[3]).unwrap()).unwrap();
    let native=c3::c3_from_bytes(&std::fs::read(&args[4]).unwrap()).unwrap();
    let public=mprove::PublicJson::from_json(&std::fs::read_to_string(&args[5]).unwrap()).unwrap();
    let output:Vec<u8>=(0..public.output_hex.len()).step_by(2).map(|i|u8::from_str_radix(&public.output_hex[i..i+2],16).unwrap()).collect();
    assert_eq!(public.program_hex,mprove::audit::hex(&vk.program_sha256));
    assert_eq!(mprove::audit::decode_hex64(&public.input_hex).unwrap(),input);
    let n=native.log2_t; let a=vk.log_rows_rom;
    let layout=Layout::new(a,30,n);
    let lower=pcs::pcs_proof_from_bytes(&std::fs::read(format!("{}.lower-pcs",args[4])).unwrap(),n,a,&[]).unwrap();
    let mut ts=lower_start(&vk,&input,&output,n,native.retired,native.requested_cycles,&lower.cm_g);
    let vs=protocol3::vs_proof_from_bytes(&std::fs::read(format!("{}.lower-vs",args[4])).unwrap()).unwrap();
    let claims=protocol3::verify_vs(a,n,&input,&vs,&mut ts).unwrap();
    let payload=std::fs::read(format!("{}.lower-consumers",args[4])).unwrap();
    let mut cursor=0usize;
    let mut read=|| { let len=u32::from_le_bytes(payload[cursor..cursor+4].try_into().unwrap()) as usize; cursor+=4;
        let bytes=&payload[cursor..cursor+len]; cursor+=len; bytes };
    let store=virtual_store_spec(&layout).unwrap(); let mut routes=vec![]; let mut receipts=vec![];
    for (slot,c) in claims.iter().enumerate() {
        match c.poly {
            PolyId::Segment(code) if code==SegId::Pc.code() || code==SegId::RamWa.code() || code==SegId::Rdv.code()=>{
                let spec=projection_spec(code,&vk,&layout);
                let p=spec.decode(read()).unwrap();let r=spec.verify(c,&p,&mut ts).unwrap();
                routes.push(SegmentRoute::Projection(spec));receipts.push((slot,r));
            },
            PolyId::Segment(code) if code==SegId::RamWv.code() => {
                let p=store.decode(read()).unwrap(); let r=store.verify(c,&p,&mut ts).unwrap();
                routes.push(SegmentRoute::Store(store.clone())); receipts.push((slot,r));
            },
            PolyId::Segment(code) if code==SegId::StateIn.code() || code==SegId::StateOut.code() => {
                let width=layout.alloc_width(SegId::IncState) as usize;
                let initial=(0..width).map(|b|if b<a as usize {((vk.entry_micro_pc>>b)&1) as u8} else {0}).collect();
                let spec=PrefixState::new(c.poly,PolyId::Segment(SegId::IncState.code()),n as usize,
                    width.trailing_zeros() as usize,initial,code==SegId::StateOut.code()).unwrap();
                let p=spec.decode(read()).unwrap(); let r=spec.verify(c,&p,&mut ts).unwrap();
                routes.push(SegmentRoute::PrefixState(spec)); receipts.push((slot,r));
            },
            _=>routes.push(SegmentRoute::Direct),
        }
    }
    assert_eq!(cursor,payload.len());
    let plan=ConsumerPlan::new(&protocol3::segment_layout_from(&layout).unwrap(),n as usize,routes).unwrap();
    let remaining=plan.resolve(&claims,&receipts).unwrap();
    let mut leaves=vec![]; for (_,r) in &receipts { leaves.extend(residuals(r,&layout)); }
    pcs::verify_pcs_after_commit(a,n,&[],&remaining.direct,&leaves,&lower,&mut ts).unwrap();
    println!("PROGRAM_FREE_LOWER_VERIFY_PASS covered=6 residual_leaves={} established_bits=0",leaves.len());
}
```
