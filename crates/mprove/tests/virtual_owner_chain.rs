//! Real VS -> RouterShift -> batched register Twist -> address reductions.
//! Direct residuals and root's A1 full-layout claims share ONE early PCS.
//! RAM/bytecode are checked here as exact source oracles, not claimed
//! to be a complete Construction 3 proof or an activation of its CLI.
use marith::layout::{Layout,SegId};
use mfield::{tower256::F256 as F,K};
use mhash::{dom,Transcript};
use mpoly::{PolyId,VirtualClaim};
use mprove::{ecall_a1,memwire256 as tw,protocol3,virtual_consumer::{Inventory,Owner,owner},
    virtual_layout::DirectLayout,virtual_registers,virtual_shift,virtual_state};

fn unit(index: usize,n: usize)->Vec<F> {(0..n).map(|b|if index>>b&1==0{F::ZERO}else{F::ONE}).collect()}
fn source(witness: &mspartan::WitnessBits,base: usize,columns: usize,n: usize)->Vec<u8> {
    (0..columns*(1<<n)).map(|i|witness.bit(i/columns,base+i%columns)).collect()
}
fn eval_request(layout:&Layout,witness:&mspartan::WitnessBits,c:&VirtualClaim)->F {
    let PolyId::Segment(code)=c.poly else {panic!("segment expected")};
    let seg=SegId::from_code(code).unwrap();let n=layout.log_t as usize;
    let bytes=source(witness,layout.col_base(seg) as usize,layout.alloc_width(seg) as usize,n);
    let point=[&c.point[n..],&c.point[..n]].concat();
    mpoly::mle_eval256(&bytes.iter().map(|&b|K(b as u128)).collect::<Vec<_>>(),&point)
}
fn program()->mvm::elf::Program {
    fn addi(rd:u32,rs:u32,imm:u32)->u32 {(imm<<20)|(rs<<15)|(rd<<7)|0x13}
    // Both nonzero static shift selectors, a write to x11, then ECALL.
    let words=[addi(1,0,37),(3<<20)|(1<<15)|(1<<12)|(2<<7)|0x13,
        (2<<20)|(2<<15)|(5<<12)|(10<<7)|0x13,addi(11,0,8),addi(17,0,3),0x73,
        addi(10,0,0),addi(17,0,93),0x73];
    let code=words.into_iter().flat_map(u32::to_le_bytes).collect();
    let elf=mvm::elf::testutil::build_test_elf(0x1000,&[(0x1000,mvm::elf::PF_R|mvm::elf::PF_X,code)]);
    mvm::elf::load(&elf).unwrap()
}

#[test]
fn actual_shift_register_address_and_a1_residuals_share_one_direct_only_pcs() {
    let program=program();let expanded=mvm::virt::expand(&program).unwrap();let input=[7;32];
    let records=protocol3::run_guest(&program,&expanded,input,128).unwrap();
    let system=protocol3::build_vs_with_records(&program,&records,&input).unwrap();
    let layout=Layout::new(system.a_rom,30,system.log_t);let n=system.log_t as usize;
    let regs=tw::build_mem_witness(&records,system.log_t).regs;
    let params=tw::TwistStageParams{a:6,d:2,n,p:2,log_words:0,regs:true,
        inc_code:tw::AUX_INC_REGS,prior_row_low:false};
    let aux=tw::build_twist_aux(&regs,&params);
    let extras:Vec<_>=aux.iter().map(|(code,table)|(*code,table.bits.trailing_zeros() as usize)).collect();
    let direct=DirectLayout::new(&layout,&extras).unwrap();
    let cubes=layout.seg_subcubes();
    let mut tables=Vec::new();
    for (i,cube) in cubes.iter().enumerate() {
        if direct.full_to_direct()[i].is_some() {
            tables.push(source(&system.w_rows,cube.start as usize,1<<cube.log_len,n));
        }
    }
    tables.extend(aux.iter().map(|(_,t)|(0..t.bits).map(|i|t.bit(i) as u8).collect::<Vec<_>>()));
    let g=mpcs::mosaic::build_g(&direct.mosaic,&tables.iter().map(Vec::as_slice).collect::<Vec<_>>());
    let packed=mpcs::ringswitch::pack_bits(&g);
    let pcs_params=mpcs::params::params_for_log_len(direct.mosaic.l() as u32-7);
    let (cm,_)=mpcs::commit::commit(&packed,&pcs_params);
    // Source commitment is fixed before VS or any consumer challenge.
    let begin=||{let mut ts=Transcript::new("virtual-owner-chain-real-pcs-v1");
        ts.absorb_bytes(dom::PROOF_INIT,&program.sha256);ts.absorb_bytes(dom::PROOF_INIT,&input);
        ts.absorb_bytes(dom::PCS,&cm);ts};
    let mut tp=begin();
    let (vs,vs_claims)=protocol3::prove_vs(&system,&input,&mut tp).unwrap();
    let mut pi=Inventory::from_vs(system.a_rom,system.log_t,&vs_claims).unwrap();
    let shift=virtual_shift::prove(&mut tp,&layout,&mut pi,&system.w_rows).unwrap();
    let reg=virtual_registers::prove(&mut tp,&layout,&mut pi,&system.w_rows,&regs).unwrap();
    let state=virtual_state::prove_inventory(&mut tp,&layout,expanded.entry_micro_pc,&mut pi,&system.w_rows).unwrap();
    let a1_base=layout.col_base(SegId::Alu) as usize+marith::visa::alu_bits::EC_A1 as usize;
    let a1_words:Vec<_>=(0..1<<n).map(|j|(0..64).fold(0u64,|v,b|
        v|((system.w_rows.bit(j,a1_base+b) as u64)<<b))).collect();
    let (a1,a1_claims)=ecall_a1::prove(&mut tp,&layout,&a1_words,&regs).unwrap();
    for c in a1_claims {pi.add_stage((c.code,c.point,c.value)).unwrap();}
    let mut tv=begin();
    let verified=protocol3::verify_vs(system.a_rom,system.log_t,&input,&vs,&mut tv).unwrap();
    let mut vi=Inventory::from_vs(system.a_rom,system.log_t,&verified).unwrap();
    virtual_shift::verify(&mut tv,&layout,&mut vi,&shift).unwrap();
    virtual_registers::verify(&mut tv,&layout,&mut vi,&reg).unwrap();
    virtual_state::verify_inventory(&mut tv,&layout,expanded.entry_micro_pc,&mut vi,&state).unwrap();
    for c in ecall_a1::verify(&mut tv,&layout,&a1).unwrap(){vi.add_stage((c.code,c.point,c.value)).unwrap();}
    assert_eq!(pi.direct_stage,vi.direct_stage);
    // Every remaining request is retained, inspected and independently
    // evaluated, including all 32 Router selector and all register-index
    // requests. This explicit oracle boundary is not a missing-owner proof.
    let mut outstanding=0;
    for own in [Owner::Ram,Owner::Bytecode] {
        let (pc,pq)=pi.take(own).unwrap();let (vc,vq)=vi.take(own).unwrap();
        assert_eq!(pc.len(),vc.len());assert_eq!(pq.len(),vq.len());
        for (p,v) in pq.iter().zip(&vq) {assert_eq!((p.poly,&p.point,p.value),(v.poly,&v.point,v.value));}
        for q in &vq {assert_eq!(eval_request(&layout,&system.w_rows,q),q.value);}
        outstanding+=vq.len();
        if own==Owner::Bytecode {assert!(vq.len()>=35,"all selector and address-bit producers retained");}
    }
    assert!(outstanding>0);
    let pclaims=pi.finish_exact().unwrap();let vclaims=vi.finish_exact().unwrap();assert_eq!(pclaims,vclaims);
    let claims:Vec<_>=vclaims.iter().map(|c|direct.map(c).unwrap()).collect();
    for (i,p,v) in &claims {
        assert_eq!(mpoly::mle_eval256(&tables[*i].iter().map(|&b|K(b as u128)).collect::<Vec<_>>(),p),*v);
        assert!(owner(cubes.iter().enumerate().find(|(old,_)|direct.full_to_direct()[*old]==Some(*i))
            .map(|(_,c)|c.id.unwrap()).unwrap_or(SegId::IncState)).unwrap().is_none());
    }
    let batch=mpcs::mosaic::prove_batch(&mut tp,&direct.mosaic,&g,&claims);
    let (rs,r,v)=mpcs::ringswitch::prove_ringswitch_with_eval(&mut tp,&g,&batch.r_G,batch.v_G);
    let mut prover=mpcs::evalarg::LigeritoProver::new(pcs_params.clone(),packed);
    let lig=prover.open(&mut tp,&r,v);
    let derived=mpcs::mosaic::verify_batch(&mut tv,&direct.mosaic,&claims,&batch.round_msgs,batch.v_G).unwrap();
    assert_eq!(derived,batch.r_G);
    let (rv,vv)=mpcs::ringswitch::check_ringswitch(&mut tv,&derived,batch.v_G,&rs).unwrap();
    assert_eq!((r,v),(rv.clone(),vv));
    assert!(mpcs::evalarg::verify(&pcs_params,&cm,&rv,vv,&lig,&mut tv));
    assert_eq!(tp.challenge_field256(99),tv.challenge_field256(99));
    assert!(direct.full_to_direct().iter().filter(|i|i.is_some()).count()<cubes.len());
    eprintln!("OWNER_CHAIN actual_vs=PASS shift=PASS register_batch_twist_address=PASS a1_exact_remap=PASS early_direct_only_pcs=PASS outstanding_owner_oracle_requests={outstanding}");

    // A changed incoming VS register request cannot keep the same chain.
    let mut wrong=verified.clone();
    let q=wrong.iter_mut().find(|q|q.poly==PolyId::Segment(SegId::Rs1v.code())).unwrap();q.value=q.value+F::ONE;
    let mut ts=begin();protocol3::verify_vs(system.a_rom,system.log_t,&input,&vs,&mut ts).unwrap();
    let mut inv=Inventory::from_vs(system.a_rom,system.log_t,&wrong).unwrap();
    virtual_shift::verify(&mut ts,&layout,&mut inv,&shift).unwrap();
    assert!(virtual_registers::verify(&mut ts,&layout,&mut inv,&reg).is_err());
}

#[test]
fn exact_component_mapping_rejects_virtual_unknown_ambiguous_or_wrong_local_dimensions() {
    let layout=Layout::new(6,30,3);let direct=DirectLayout::new(&layout,&[]).unwrap();
    let cubes=layout.seg_subcubes();let mut counts=std::collections::BTreeMap::new();
    for (i,cube) in cubes.iter().enumerate() {
        let point=unit(0,cube.log_len as usize+3);
        let claim=(ecall_a1::EXACT_COMPONENT|i as u32,point.clone(),F::ONE);
        if owner(cube.id.unwrap()).unwrap().is_some(){assert!(direct.map(&claim).is_err());continue;}
        let (mapped,local,value)=direct.map(&claim).unwrap();
        assert_eq!(Some(mapped),direct.full_to_direct()[i]);assert_eq!(local,point);assert_eq!(value,F::ONE);
        let mut bad=claim.clone();bad.1.pop();assert!(direct.map(&bad).is_err());
        *counts.entry((cube.id.unwrap().code(),point.len())).or_insert(0usize)+=1;
    }
    for ((code,len),count) in counts {if count>1 {assert!(direct.map(&(code,unit(0,len),F::ZERO)).is_err());}}
    assert!(direct.map(&(ecall_a1::EXACT_COMPONENT|cubes.len() as u32,vec![],F::ZERO)).is_err());
    assert!(DirectLayout::new(&layout,&[(100,9),(100,9)]).is_err());
    assert!(DirectLayout::new(&layout,&[(ecall_a1::EXACT_COMPONENT,9)]).is_err());
}
