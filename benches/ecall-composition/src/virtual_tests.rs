//! Staged activation: register values are genuinely uncommitted. Every other
//! current source remains committed, including Fetch/Pc for their owner.
//! This consumes actual VS AND RouterShift prior requests before closing VMEM.
use crate::{ecall_a1, memwire256 as tw, virtual_memory as owner};
use marith::layout::{Layout,SegId};
use mfield::{tower256::F256 as F,K};
use mhash::{dom,Transcript};
use mpcs::{commit,evalarg::total as joint,mosaic,ringswitch};
use mpoly::{PolyId,VirtualClaim};
use mprove::{memstages as tape,memwire_stages256 as router,pcs,protocol3 as vs};
use std::sync::Arc;
type C=(u32,Vec<F>,F);
fn converted(cs:&[tw::StageClaim])->Vec<C>{cs.iter().map(|c|(c.code,c.point.clone(),c.value)).collect()}
fn column(layout:&Layout,id:SegId,col:u64,row:&[F],value:F)->C{
    let (i,cube)=layout.seg_subcubes().into_iter().enumerate().find(|(_,c)|c.id==Some(id)
        &&col>=c.start&&col<c.start+(1<<c.log_len)).unwrap();
    let mut p:Vec<_>=(0..cube.log_len).map(|b|F::from_k(K(((col-cube.start)>>b&1) as u128))).collect();
    p.extend_from_slice(row);(ecall_a1::EXACT_COMPONENT|i as u32,p,value)
}
fn shift_claims(l:&Layout,s:&router::ShiftChecks)->(VirtualClaim,Vec<C>){
    let mut source=s.rho[21..].to_vec();source.extend_from_slice(&s.rho[8..14]);
    let request=VirtualClaim{poly:PolyId::Segment(SegId::Rs1v.code()),point:source,value:s.rs1v_claim};
    let mut p=s.r_o.clone();p.extend_from_slice(&s.r_j);
    let mut direct=vec![(SegId::ShiftOut.code(),p,s.y_claim)];
    for (start,values) in [(98+2*l.a_rom as u64,&s.hlo_lanes),(114+2*l.a_rom as u64,&s.hhi_lanes)]{
        for (i,&v) in values.iter().enumerate(){direct.push(column(l,SegId::Fetch,l.col_base(SegId::Fetch)+start+i as u64,&s.rho[21..],v));}
    }
    (request,direct)
}
fn bytecode_claim(l:&Layout,q:&VirtualClaim)->C{
    let PolyId::Segment(code)=q.poly else{panic!("bytecode source identity")};
    let id=SegId::from_code(code).unwrap();assert!(matches!(id,SegId::Pc|SegId::Fetch));
    let i=l.seg_subcubes().iter().position(|c|c.id==Some(id)).unwrap();
    let n=l.log_t as usize;let p=q.point[n..].iter().chain(&q.point[..n]).copied().collect();
    (ecall_a1::EXACT_COMPONENT|i as u32,p,q.value)
}
fn bind_claims(ts:&mut Transcript,cs:&[(usize,Vec<F>,F)]){
    ts.absorb_u32(dom::MOSAIC,cs.len() as u32);
    for (i,p,v) in cs{ts.absorb_u32(dom::MOSAIC,*i as u32);for &x in p{ts.absorb_field256(dom::MOSAIC,x)}ts.absorb_field256(dom::MOSAIC,*v);}
}

#[test]
fn actual_vs_range_router_prior_vmem_a1_and_all_tape_claims_without_register_commitments(){
    let program=super::tests::fixture();let input=std::array::from_fn(|i|(i as u8).wrapping_mul(37).wrapping_add(129));
    let exp=mvm::virt::expand(&program).unwrap();let records=vs::run_guest(&program,&exp,input,4096).unwrap();
    let sys=vs::build_vs_with_records(&program,&records,&input).unwrap();let l=Layout::new(sys.a_rom,30,sys.log_t);let n=sys.log_t as usize;
    let output:Vec<_>=records.iter().filter(|r|r.tape_len>0).flat_map(|r|r.tape_val.to_le_bytes()[..r.tape_len as usize].to_vec()).collect();
    assert_eq!(output,(1..=8).flat_map(|i|input[..i].to_vec()).collect::<Vec<_>>());
    // This is root's actual range relation, not the older RAM branch's s1.
    let columns=marith::cols::Cols::new(l.clone());let z=marith::r1cs::ZCols::new(l.a_rom,l.total_cols());
    let s1=marith::s1::build_s1(&columns,&marith::visa::MachineConfig::FULL,&z);
    assert_eq!(s1.mats.rows.iter().filter(|r|matches!(s1.reg.info(r.id).unwrap().name,"tape.a1_high_zero"|"tape.a1_range")).count(),61);
    let regs=tw::build_mem_witness(&records,sys.log_t).regs;
    let params=tw::TwistStageParams{a:6,d:2,n,p:2,log_words:0,regs:true,inc_code:tw::AUX_INC_REGS,prior_row_low:false};
    let tt=tape::build_tape_tables(&sys.w_rows,l.col_base(SegId::Tape) as usize,&output,sys.log_t).unwrap();
    let scan=mmem::twist::TwistTrace{a:1,n,read_addrs:vec![vec![0;1<<n]],write_addrs:vec![0;1<<n],
        incs:tt.f_off.iter().zip(&tt.f_offs).map(|(a,b)|(a.0^b.0) as u64).collect(),m0:vec![0;2]};
    let sp=tw::TwistStageParams{a:1,d:1,n,p:1,log_words:0,regs:false,inc_code:tw::AUX_INC_SCAN,prior_row_low:true};
    let scodes=vec![tape::AUX_OFFW,tape::AUX_OFFSW];
    let mut extra:Vec<_>=tape::tape_component_lens(sys.log_t,tt.log_l2).into_iter().zip(&tt.bits).map(|((c,_),b)|(c,(**b).clone())).collect();
    extra.extend(tw::build_twist_aux(&regs,&params));extra.extend(tw::build_twist_aux(&scan,&sp));
    let cubes=l.seg_subcubes();
    let full:Vec<_>=cubes.iter().enumerate().filter(|(_,c)|!matches!(c.id,Some(SegId::Rs1v|SegId::Rs2v|SegId::Rdv))).map(|(i,_)|i).collect();
    assert_eq!(cubes.len()-full.len(),3);
    let mut lens:Vec<_>=full.iter().map(|&i|cubes[i].log_len as usize+n).collect();
    lens.extend(extra.iter().map(|(_,b)|b.bits.trailing_zeros() as usize));
    let mut log=13.max(*lens.iter().max().unwrap());
    let ml=loop{if let Ok(m)=mosaic::MosaicLayout::with_log_len(&lens,log){break m}log+=1;};
    let mut g=vec![K::ZERO;1usize<<(ml.l()-7)];
    for (i,&index) in full.iter().enumerate(){let cube=&cubes[index];let w=1usize<<cube.log_len;
        for row in 0..1<<n{for col in 0..w{if sys.w_rows.bit_padded(row,cube.start as usize+col)!=0{let k=ml.block_start(i)+row*w+col;g[k>>7].0|=1u128<<(k&127);}}}}
    for (j,(_,bits)) in extra.iter().enumerate(){for k in 0..bits.bits{if bits.bit(k){let k=ml.block_start(full.len()+j)+k;g[k>>7].0|=1u128<<(k&127);}}}
    let gp=mpcs::params::params_for_log_len((ml.l()-7) as u32);let (root,matrix)=commit::commit(&g,&gp);
    let map=|cs:&[C]|->Result<Vec<(usize,Vec<F>,F)>,String>{cs.iter().map(|(code,p,v)|{
        let i=if code&ecall_a1::EXACT_COMPONENT!=0{full.iter().position(|i|*i==(code&!ecall_a1::EXACT_COMPONENT) as usize).ok_or("uncommitted register source")?}
            else if let Some(id)=SegId::from_code(*code){full.iter().position(|&i|cubes[i].id==Some(id)&&cubes[i].log_len as usize+n==p.len()).ok_or("retained segment source")?}
            else{full.len()+extra.iter().position(|(c,b)|c==code&&b.bits==1usize<<p.len()).ok_or("aux code/dimension source")?};
        if lens[i]!=p.len(){return Err("exact source dimension".into())}Ok((i,p.clone(),*v))}).collect()};
    let vk=mprove::preprocess::preprocess(&program).unwrap().vk;
    let initial=||{let mut ts=super::tests::prefix(&vk,&root,&input,&output,&l,&[]);
        ts.absorb_bytes(dom::PROOF_INIT,b"staged-VMEM-register-owner-with-RouterShift-v1");
        for &i in &full{ts.absorb_u32(dom::PROOF_INIT,i as u32)}for &(c,ref b) in &extra{ts.absorb_u32(dom::PROOF_INIT,c);ts.absorb_u32(dom::PROOF_INIT,b.bits.trailing_zeros());}ts};
    let word=|base:u64|->Vec<u64>{(0..1<<n).map(|j|(0..64).fold(0,|v,b|v|((sys.w_rows.bit_padded(j,base as usize+b) as u64)<<b))).collect()};
    let lanes=records.iter().map(|r|(r.row.hlo,r.row.hhi)).collect::<Vec<_>>();
    let mut tp=initial();let (vsp,_)=vs::prove_vs(&sys,&input,&mut tp).unwrap();
    let mut tv=initial();let vsc=vs::verify_vs(sys.a_rom,sys.log_t,&input,&vsp,&mut tv).unwrap();
    assert_eq!(vsc.len(),cubes.len());
    let shift=router::shift_stage_prove(&mut tp,&word(l.col_base(SegId::Rs1v)),&word(l.col_base(SegId::ShiftOut)),&lanes,n);
    let shift=router::shift_stage_from_bytes(&router::shift_stage_to_bytes(&shift.proof)).unwrap();
    let shifted=router::shift_stage_verify(&mut tv,n,&shift).unwrap();let (sr,router_direct)=shift_claims(&l,&shifted);
    let mut requests=Vec::new();let mut direct_vs=Vec::new();
    for (i,c) in vsc.iter().enumerate(){let id=cubes[i].id.unwrap();assert_eq!(c.poly,PolyId::Segment(id.code()));
        if matches!(id,SegId::Rs1v|SegId::Rs2v|SegId::Rdv){requests.push(c.clone())}
        else{let p=c.point[n..].iter().chain(&c.point[..n]).copied().collect();direct_vs.push((ecall_a1::EXACT_COMPONENT|i as u32,p,c.value));}}
    requests.push(sr);assert_eq!(requests.len(),4,"complete VS plus actual router prior");
    let (rp,rr)=owner::prove(&mut tp,&l,&params,&regs,None,&sys.w_rows,&requests).unwrap();
    let rbytes=owner::to_bytes(&l,&params,&rp).unwrap();let rp=owner::from_bytes(&l,&params,&rbytes).unwrap();
    let rv=owner::verify(&mut tv,&l,&params,&requests,&rp).unwrap();assert!(rv.initial.is_empty());
    let (ap,ac)=ecall_a1::prove(&mut tp,&l,&word(l.col_base(SegId::Alu)+marith::visa::alu_bits::EC_A1 as u64),&regs).unwrap();
    let av=ecall_a1::verify(&mut tv,&l,&ap).unwrap();assert_eq!(converted(&ac),converted(&av));
    let alloc=l.alloc_width(SegId::Tape).trailing_zeros() as usize;let mut tb=msumcheck::BitTab::zeroed(1usize<<(alloc+n));
    for k in 0..tb.bits{if sys.w_rows.bit_padded(k>>alloc,l.col_base(SegId::Tape) as usize+(k&((1<<alloc)-1)))!=0{tb.set_bit(k)}}
    let (tproof,tc)=tape::prove_tape(&tt,SegId::Tape.code(),alloc,&Arc::new(tb),&mut tp).unwrap();
    assert_eq!(tc,tape::verify_tape(sys.log_t,tt.log_l2,output.len(),SegId::Tape.code(),alloc,&output,&tproof,&mut tv).unwrap());
    let so=tw::twist_stage_prove(&mut tp,&scan,&sp,&[],scodes.clone());
    assert_eq!(converted(&so.claims),converted(&tw::twist_stage_verify(&mut tv,&sp,&scodes,&so.proof).unwrap()));
    let assemble=|rr:owner::Residual,a1:Vec<tw::StageClaim>|{let mut out=direct_vs.clone();out.extend(router_direct.clone());
        out.extend(converted(&rr.direct));out.extend(rr.bytecode.iter().map(|q|bytecode_claim(&l,q)));out.extend(converted(&a1));out.extend(tc.clone());out.extend(converted(&so.claims));out};
    let all=assemble(rr,ac);for c in &all{assert_eq!(c.2,super::tests::source(c,&l,&sys.w_rows,&extra),"source code {}",c.0)}
    let mapped=map(&all).unwrap();bind_claims(&mut tp,&mapped);
    let wb=mosaic::prove_batch_packed(&mut tp,&ml,&g,&mapped);let (wr,point,value)=ringswitch::prove_ringswitch_with_eval_packed(&mut tp,&g,&wb.r_G,wb.v_G);
    let wi=joint::ProverInput{statement:joint::Statement{label:0,params:gp.clone(),root,point,value},table:g,matrix};
    let rom=tape::rom_bit_table(&mvm::rom::Rom::build(&exp));let ram=mprove::preprocess::ram0_bit_table(&mprove::preprocess::ram0_word_list(&program).unwrap());
    let rn=rom.len().trailing_zeros()-7;let an=ram.len().trailing_zeros()-7;
    let static_claims=|bits:&[u8]|{let p=vec![F{lo:K(7),hi:K(11)};bits.len().trailing_zeros() as usize];let b=msumcheck::BitTab::from_bytes(bits);vec![(p.clone(),tape::mle_eval_bits256(&b,&p))]};
    let rc=static_claims(&rom);let ic=static_claims(&ram);
    let (romp,ri)=pcs::total::reduce_program_table(pcs::total::ROM,pcs::total::ProgramTable{bits:&rom,claims:&rc,params_log_len:rn,root:vk.cm_rom},&mut tp).unwrap();
    let (ramp,ai)=pcs::total::reduce_program_table(pcs::total::RAM0,pcs::total::ProgramTable{bits:&ram,claims:&ic,params_log_len:an,root:vk.cm_ram0},&mut tp).unwrap();
    let statements=vec![wi.statement.clone(),ri.statement.clone(),ai.statement.clone()];
    let proof=joint::open(vec![wi,ri,ai],&mut tp).unwrap();let encoded=proof.to_bytes(&statements).unwrap();
    let proof=joint::TotalProof::from_bytes(&encoded,&statements).unwrap();
    let replay=|requests:&[VirtualClaim],alter:Option<(usize,u8)>|->Result<(),String>{let mut ts=initial();
        let verified_vs=vs::verify_vs(sys.a_rom,sys.log_t,&input,&vsp,&mut ts)?;
        let verified_shift=router::shift_stage_verify(&mut ts,n,&shift)?;
        // The caller inventory comes from successful producers, never from
        // proof-supplied request ids or an independently truncated list.
        let mut expected:Vec<_>=verified_vs.into_iter().filter(|c|matches!(c.poly,
            PolyId::Segment(code) if [SegId::Rs1v.code(),SegId::Rs2v.code(),SegId::Rdv.code()].contains(&code))).collect();
        expected.push(shift_claims(&l,&verified_shift).0);
        if expected.len()!=requests.len()||expected.iter().zip(requests).any(|(a,b)|a.poly!=b.poly||a.point!=b.point||a.value!=b.value){return Err("complete verifier-derived register inventory".into())}
        let rr=owner::verify(&mut ts,&l,&params,requests,&rp)?;
        let ac=ecall_a1::verify(&mut ts,&l,&ap)?;
        tape::verify_tape(sys.log_t,tt.log_l2,output.len(),SegId::Tape.code(),alloc,&output,&tproof,&mut ts)?;
        tw::twist_stage_verify(&mut ts,&sp,&scodes,&so.proof)?;
        let mut claims=assemble(rr,ac);if let Some((i,mode))=alter{if mode==2{claims.remove(i);}else{claims[i].2=claims[i].2+if mode==0{F::ONE}else{F{lo:K::ZERO,hi:K(1<<127)}};}}
        let mapped=map(&claims)?;bind_claims(&mut ts,&mapped);let p=mosaic::verify_batch(&mut ts,&ml,&mapped,&wb.round_msgs,wb.v_G)?;
        if p!=wb.r_G{return Err("batch challenge echo".into())}let (point,value)=ringswitch::check_ringswitch(&mut ts,&wb.r_G,wb.v_G,&wr)?;
        let ws=joint::Statement{label:0,params:gp.clone(),root,point,value};
        let rs=pcs::total::verify_program_table(pcs::total::ROM,pcs::total::ProgramClaims{claims:&rc,params_log_len:rn,root:vk.cm_rom},&romp,&mut ts)?;
        let ass=pcs::total::verify_program_table(pcs::total::RAM0,pcs::total::ProgramClaims{claims:&ic,params_log_len:an,root:vk.cm_ram0},&ramp,&mut ts)?;
        if !joint::verify(&[ws,rs,ass],&proof,&mut ts){return Err("one total argument rejected".into())}Ok(())};
    replay(&requests,None).unwrap();
    for i in 0..all.len(){for mode in 0..3{assert!(replay(&requests,Some((i,mode))).is_err());}}
    for i in 0..requests.len(){let mut bad=requests.clone();bad.remove(i);assert!(replay(&bad,None).is_err());
        let mut bad=requests.clone();bad[i].value=bad[i].value+F::ONE;assert!(replay(&bad,None).is_err());
        let mut bad=requests.clone();bad[i].point[0]=bad[i].point[0]+F{lo:K::ZERO,hi:K(1<<127)};assert!(replay(&bad,None).is_err());}
    for id in [SegId::Rs1v,SegId::Rs2v,SegId::Rdv]{let i=cubes.iter().position(|c|c.id==Some(id)).unwrap();assert!(map(&[(ecall_a1::EXACT_COMPONENT|i as u32,vec![F::ZERO;n+6],F::ZERO)]).is_err());}
    let remaps=all.iter().filter(|c|c.0&ecall_a1::EXACT_COMPONENT!=0&&(c.0&!ecall_a1::EXACT_COMPONENT) as usize>3).count();
    // Reuse the canonical total-PCS codec: the retained-component packing
    // has the same public bit dimension and schedules as this geometry.
    let extra_lens:Vec<_>=extra.iter().map(|(c,b)|(*c,b.bits.trailing_zeros() as usize)).collect();
    assert_eq!(pcs::mosaic_layout_for(l.a_rom,l.log_t,&extra_lens).unwrap().2,ml.l());
    let total=pcs::total::TotalPcsProof{witness:pcs::total::WitnessReduction{cm_g:root,batch:wb,rs:wr},
        rom:romp,ram0:ramp,evaluation:proof};
    let pcs_bytes=pcs::total::to_bytes(&total,l.a_rom,l.log_t,&extra_lens,rn,an).unwrap();
    if let Some(path)=std::env::var_os("ECALL_VMEM_OUT"){
        let out=std::path::PathBuf::from(path);std::fs::create_dir_all(&out).unwrap();
        for (name,bytes) in [("VS.bin",vs::vs_proof_to_bytes(&vsp)),("Shift.bin",router::shift_stage_to_bytes(&shift)),
            ("VMEM.bin",rbytes.clone()),("A1.bin",ap.to_bytes()),("Tape.bin",tape::tape_stage_to_bytes(&tproof)),
            ("Scan.bin",tw::twist_stage_to_bytes(&so.proof)),("Mosaic.bin",pcs_bytes.clone()),
            ("key.bin",vk.to_bytes()),("input.bin",input.to_vec()),("output.bin",output.clone())]{std::fs::write(out.join(name),bytes).unwrap();}
        let hex=|v:F|v.canonical_bytes().iter().map(|b|format!("{b:02x}")).collect::<String>();
        let mut certificate=String::from("ordinal\tcode\tvariables\tpoint_F256_LE\tvalue_F256_LE\tsource_F256_LE\n");
        for (i,c) in all.iter().enumerate(){certificate+=&format!("{i}\t{}\t{}\t{}\t{}\t{}\n",c.0,c.1.len(),c.1.iter().map(|&x|hex(x)).collect::<String>(),hex(c.2),hex(super::tests::source(c,&l,&sys.w_rows,&extra)));}
        std::fs::write(out.join("coverage.tsv"),certificate).unwrap();
        let mut rq=String::from("ordinal\torigin\tsegment\tvariables\tpoint_F256_LE\tvalue_F256_LE\n");
        for (i,q) in requests.iter().enumerate(){rq+=&format!("{i}\t{}\t{:?}\t{}\t{}\t{}\n",if i==3{"RouterShift"}else{"VS"},q.poly,q.point.len(),q.point.iter().map(|&x|hex(x)).collect::<String>(),hex(q.value));}
        std::fs::write(out.join("requests.tsv"),rq).unwrap();
        let mut layout=String::from("full_index\tretained_index\tsegment\tvariables\n");
        for (i,cube) in cubes.iter().enumerate(){layout+=&format!("{i}\t{}\t{:?}\t{}\n",full.iter().position(|&j|j==i).map(|i|i.to_string()).unwrap_or_else(||"UNCOMMITTED".into()),cube.id.unwrap(),cube.log_len as usize+n);}
        std::fs::write(out.join("layout.tsv"),layout).unwrap();
        let (spans,codewords)=super::accounting::describe(&total,&pcs_bytes,l.a_rom,l.log_t,&extra_lens,rn,an);
        std::fs::write(out.join("mosaic-spans.tsv"),spans).unwrap();std::fs::write(out.join("codewords.tsv"),codewords).unwrap();
    }
    println!("VMEM_A1_RANGE_TAPE_ROUTER_COMPOSITION_PASS requests={} residuals={} remapped_exact={} virtual_register_commitments=0 range_rows=61 total_arguments=1 VMEM_B={} A1_B={} Tape_B={} Scan_B={} joint_B={} fullPCS_B={}",requests.len(),all.len(),remaps,rbytes.len(),ap.to_bytes().len(),tape::tape_stage_to_bytes(&tproof).len(),tw::twist_stage_to_bytes(&so.proof).len(),encoded.len(),pcs_bytes.len());
}
