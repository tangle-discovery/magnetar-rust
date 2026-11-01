//! Independent diagnostic: calls immutable production algorithms; changes no implementation.
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mprove::{c3, memstages::*, pcs, protocol3};
use std::{env, fs, sync::Arc};
include!("source-registry.rs");
fn h(v:F256)->String { format!("{:032x}{:032x}",v.hi.0,v.lo.0) }
fn point(p:&[F256])->String { format!("[{}]",p.iter().map(|x|format!("\"{}\"",h(*x))).collect::<Vec<_>>().join(",")) }
fn mle(tab:&msumcheck::BitTab,p:&[F256])->F256 {
    assert_eq!(tab.bits,1usize<<p.len());
    let mut v:Vec<_>=(0..tab.bits).map(|i|F256::from_k(K(tab.bit(i) as u128))).collect();
    let mut len=v.len();
    for &r in p { for j in 0..len/2 { v[j]=v[2*j].add(r.mul(v[2*j].add(v[2*j+1]))); } len/=2; }
    v[0]
}
fn design_factors(tt:&TapeTables,records:&[mvm::micro::StepRecord],seed:&[u8;32],output:&[u8]) {
    let lt=tt.log_t as usize;let mut ts=Transcript::new("DESIGN-equation-endpoints-v1");
    for (direction,a) in [("in",5),("out",tt.log_l2 as usize)] {
        // Proposed b[3],q[a],j[3],t[n] order; each own table is t,j.
        let rho=fresh_point256(3+a+3+lt,&mut ts);
        let rowlane:Vec<_>=rho[3+a+3..].iter().chain(&rho[3+a..3+a+3]).copied().collect();
        let mut mask=msumcheck::BitTab::zeroed(1<<(lt+3));
        let mut address:Vec<_>=(0..a).map(|_|msumcheck::BitTab::zeroed(1<<(lt+3))).collect();
        for (u,r) in records.iter().enumerate(){ for j in 0..8usize {
            let (active,q)=if direction=="in" {
                let off=r.rs2v;let yes=r.ecall_kind==2&&off<32&&j<32-off as usize;(yes,if yes {off as usize+j}else{0})
            } else {let yes=j<(r.tape_len as usize);(yes,if yes {tt.f_off[u].0 as usize+j}else{0})};
            if active {mask.set_bit(u+(j<<lt));}
            for k in 0..a {if q>>k&1==1 {address[k].set_bit(u+(j<<lt));}}
        }}
        let v=mle(&mask,&rowlane);
        println!("{{\"type\":\"design\",\"id\":\"{direction}.mask\",\"kind\":\"committed\",\"point\":{},\"value\":\"{}\",\"root\":\"DESIGN-required-G\"}}",point(&rowlane),h(v));
        for k in 0..a {
            let av=mle(&address[k],&rowlane);let q=rho[3+k];let mv=F256::ONE.add(q).add(av);
            println!("{{\"type\":\"design\",\"id\":\"{direction}.A{k}\",\"kind\":\"committed\",\"point\":{},\"value\":\"{}\",\"root\":\"DESIGN-required-G\"}}",point(&rowlane),h(av));
            println!("{{\"type\":\"design\",\"id\":\"{direction}.match{k}\",\"kind\":\"affine\",\"parent\":\"{direction}.A{k}\",\"parent_point\":{},\"point\":{},\"rho_q\":\"{}\",\"value\":\"{}\",\"equation\":\"match=1+rho_q+A\",\"root\":\"DESIGN-affine-closure\"}}",point(&rowlane),point(&rho),h(q),h(mv));
        }
        let public:Vec<_>=rho[3..3+a].iter().chain(&rho[..3]).copied().collect();
        let val=q8_public_mle256(if direction=="in" {seed.as_slice()}else{output},a as u32,&public);
        println!("{{\"type\":\"design\",\"id\":\"{direction}.public\",\"kind\":\"public\",\"point\":{},\"value\":\"{}\",\"root\":\"DESIGN-verifier-public-MLE\"}}",point(&public),h(val));
    }
}
fn cpu_equations(sys:&protocol3::VsSystem,records:&[mvm::micro::StepRecord],seed:&[u8;32],layout:&marith::layout::Layout) {
    use marith::{r1cs,visa::alu_bits as ab};
    let cols=marith::cols::Cols::new(layout.clone());let zc=r1cs::ZCols::new(sys.a_rom,layout.total_cols());
    let s1=marith::s1::build_s1(&cols,&marith::visa::MachineConfig::FULL,&zc);
    let s2=marith::s2::build_s2(&cols,&marith::visa::MachineConfig::FULL,&zc);
    let a1=cols.a(ab::EC_A1,0);
    let refs1:Vec<_>=(0..64).map(|i|s1.mats.rows.iter().filter(|r|r.a.iter().chain(&r.b).chain(&r.c).any(|&(c,_)|c==a1+i)).count()).collect();
    let refs2:Vec<_>=(0..64).map(|i|s2.mats.rows.iter().filter(|r|r.a.iter().chain(&r.b).chain(&r.c).any(|&(c,_)|c==a1+i)).count()).collect();
    assert_eq!(&refs1[..4],&[1,1,1,1]);assert!(refs1[4..].iter().all(|&n|n==0)&&refs2.iter().all(|&n|n==0));
    println!("{{\"type\":\"dependency-gap\",\"name\":\"EC_A1-to-register11\",\"s1_column_references\":{refs1:?},\"s2_column_references\":{refs2:?},\"scope\":\"compiled matrices only; C3 register input ports and source references inspected separately\",\"required_owner_change\":\"authenticate full a1 against register11 and enforce 1..8 before virtual len discharge\"}}");
    let mut families=std::collections::BTreeMap::new();
    for e in s1.reg.entries(){if e.name.starts_with("ecall.")||e.name.starts_with("tape.")||e.name.starts_with("state.")||e.name.starts_with("tapeoh.") {
        let v=families.entry((e.name,e.identity)).or_insert((0,e.id,e.id));v.0+=1;v.2=e.id;
    }}
    for ((name,identity),(count,first,last)) in families {
        println!("{{\"type\":\"cpu-family\",\"name\":{name:?},\"equation\":{identity:?},\"count\":{count},\"first_id\":{first},\"last_id\":{last},\"root\":\"s1/W; specialized consumers required for virtual parents\"}}");
    }
    let x:Vec<u8>=seed.iter().flat_map(|v|(0..8).map(move |b|(v>>b)&1)).collect();
    let mut observed=None;
    for (u,r) in records.iter().enumerate(){if r.ecall_kind==2 {continue;}
        let row:Vec<_>=(0..layout.total_cols() as usize).map(|j|sys.w_rows.bit_padded(u,j)).collect();
        let mut bad=row.clone();let base=cols.a(ab::ECIN,0) as usize;
        if bad[base..base+64].iter().all(|&b|b==0) {continue;}
        let z=r1cs::build_z(&row,&x);for check in &s1.mats.rows {r1cs::check_row(check,&z,&z).unwrap();}
        bad[base..base+64].fill(0);let z=r1cs::build_z(&bad,&x);
        let violations:Vec<_>=s1.mats.rows.iter().filter(|check|r1cs::check_row(check,&z,&z).is_err()).map(|r|r.id).collect();
        assert!(!violations.is_empty());observed=Some((u,violations));break;
    }
    let (u,violations)=observed.expect("off-read nonzero ECIN calibration absent");
    println!("{{\"type\":\"equation-control\",\"name\":\"masked-off-read-ECIN\",\"row\":{u},\"constraint_violations\":{violations:?},\"scope\":\"compiled current s1 row; not a production virtual reduction\"}}");
}
fn tape_decomposition(wb:&msumcheck::BitTab,lt:usize) {
    let mut ts=Transcript::new("DESIGN-full-Tape69-v1");let p=fresh_point256(lt+7,&mut ts);
    let full=mle(wb,&p);let mut bt=msumcheck::BitTab::zeroed(1<<(lt+6));
    let mut lengths:Vec<_>=(0..5).map(|_|msumcheck::BitTab::zeroed(1<<lt)).collect();
    for u in 0..1<<lt {for col in 0..64 {if wb.bit(col+(u<<7)) {bt.set_bit(col+(u<<6));}}
        for i in 0..5 {if wb.bit(64+i+(u<<7)) {lengths[i].set_bit(u);}}
    }
    let bp:Vec<_>=p[..6].iter().chain(&p[7..]).copied().collect();let bytes=mle(&bt,&bp);
    let lv:Vec<_>=lengths.iter().map(|b|mle(b,&p[7..])).collect();
    let upper=lv.iter().enumerate().fold(F256::ZERO,|v,(i,&a)|v.add(mpoly::eq_eval256(&p[..6],i as u64).mul(a)));
    assert_eq!(full,F256::ONE.add(p[6]).mul(bytes).add(p[6].mul(upper)));
    for i in 0..5 {let changed=upper.add(mpoly::eq_eval256(&p[..6],i as u64));assert_ne!(full,F256::ONE.add(p[6]).mul(bytes).add(p[6].mul(changed)));}
    println!("{{\"type\":\"tape-decomposition\",\"scope\":\"DESIGN virtual-consumer equation over actual W; current Tape remains direct\",\"full_point\":{},\"byte_point\":{},\"cycle_point\":{},\"full_value\":\"{}\",\"byte_value\":\"{}\",\"length_values\":{},\"valid_value\":\"{}\",\"padding_zero\":true,\"native_missing_metadata_controls\":5}}",point(&p),point(&bp),point(&p[7..]),h(full),h(bytes),point(&lv[..4]),h(lv[4]));
}
fn full_controls(args:&[String]) {
    use mprove::{audit,wire};
    let vk=wire::Vk::from_bytes(&fs::read(&args[2]).unwrap()).unwrap();
    let public=wire::PublicJson::from_json(&fs::read_to_string(&args[3]).unwrap()).unwrap();
    let input=audit::decode_hex64(&public.input_hex).unwrap();let output=audit::decode_hex(&public.output_hex).unwrap();
    let wire=fs::read(&args[4]).unwrap();c3::verify_c3_for_cycles(&vk,&input,&output,&wire,256).unwrap();
    let proof=c3::c3_from_bytes(&wire).unwrap();let lt=proof.log2_t as usize;let lq=output.len().max(1).next_power_of_two().trailing_zeros();
    // Audit adapter replays the public preceding reductions. It does not implement a prover.
    let prefix=|| {
        use mprove::memwire256 as mw;
        use marith::layout::SegId;
        let mut ts=Transcript::new(c3::C3_TRANSCRIPT);
        let cm:[u8;32]=proof.mosaic_section[..32].try_into().unwrap();
        c3::bind_c3_statement(&mut ts,&vk,&input,&output,proof.log2_t,proof.retired,proof.requested_cycles,&cm).unwrap();
        protocol3::verify_vs(vk.log_rows_rom,proof.log2_t,&input,&protocol3::vs_proof_from_bytes(&proof.vs_section).unwrap(),&mut ts).unwrap();
        let regs=mw::TwistStageParams{a:mw::REGS_A,d:mw::REGS_D,n:lt,p:2,log_words:0,regs:true,inc_code:mw::AUX_INC_REGS,prior_row_low:false};
        mw::twist_stage_verify(&mut ts,&regs,&[SegId::Rs1v.code(),SegId::Rs2v.code(),SegId::Rdv.code()],&mw::twist_stage_from_bytes(&proof.regs_section).unwrap()).unwrap();
        let ram=mw::TwistStageParams{a:mw::RAM_A,d:mw::RAM_D,n:lt,p:1,log_words:vk.log_words_ram as usize,regs:false,inc_code:mw::AUX_INC_RAM,prior_row_low:false};
        mw::twist_stage_verify(&mut ts,&ram,&[SegId::RamR.code(),SegId::RamWv.code()],&mw::twist_stage_from_bytes(&proof.ram_section).unwrap()).unwrap(); ts
    };
    let program=mvm::elf::load(&fs::read(&args[5]).unwrap()).unwrap();let sys=protocol3::build_vs(&program,&input,256).unwrap();assert_eq!(sys.log_t,proof.log2_t);
    let layout=marith::layout::Layout::new(sys.a_rom,30,sys.log_t);let code=marith::layout::SegId::Tape.code();
    let tape=layout.segs.iter().find(|s|s.id==marith::layout::SegId::Tape).unwrap();let alloc=tape.alloc.trailing_zeros() as usize;
    let tt=build_tape_tables(&sys.w_rows,tape.base as usize,&output,sys.log_t).unwrap();let lens=tape_component_lens(sys.log_t,lq);
    let mut wb=msumcheck::BitTab::zeroed((1<<alloc)*(1<<lt));for i in 0..wb.bits {if sys.w_rows.bit_padded(i>>alloc,tape.base as usize+(i&((1<<alloc)-1)))==1 {wb.set_bit(i);}}
    let expected=|c:u32,p:&[F256]| if c==code {mle(&wb,p)} else {let i=lens.iter().position(|&(cc,ll)|cc==c&&ll==p.len()).unwrap();mle(&tt.bits[i],p)};
    let tapeproof=tape_stage_from_bytes(&proof.tape_section).unwrap();let cv=verify_tape(sys.log_t,lq,output.len(),code,alloc,&output,&tapeproof,&mut prefix()).unwrap();
    let (ml,codes,_)=pcs::mosaic_layout_for(sys.a_rom,sys.log_t,&c3::stage_extra_lens(sys.log_t,lq,sys.a_rom)).unwrap();
    let st=TapeStage::new(sys.log_t,lq,output.len());let kinds=tape_sc_kinds(&st,alloc,code);let mut replay=prefix();let mut index=0;
    for (s,sc) in tapeproof.scs.iter().enumerate(){let tabs=tape_sc_tabs(s,&st,alloc,output.len(),&mut replay);
        let (rho,cls)=sc_verify(&kinds[s],tape_sc_num_vars(s,&st,alloc),0,F256::ZERO,dom::TWIST,&tabs,sc,&mut replay,None).unwrap();let mut ci=0;
        for (pr,prod) in kinds[s].iter().enumerate(){for (f,k) in prod.iter().enumerate(){if let FacKind::Base(c,pos)=k {
            let (cc,pt,v)=&cls[ci];assert_eq!(cc,c);assert_eq!(*v,expected(*c,pt));assert_eq!(cv[index],cls[ci]);
            let mi=codes.iter().enumerate().find(|&(i,cc)|*cc==*c&&ml.log_len(i)==pt.len()).unwrap().0;
            println!("{{\"type\":\"c3-leaf\",\"id\":\"c3.sc{s}.p{pr}.f{f}\",\"index\":{index},\"component\":{c},\"positions\":{pos:?},\"rho\":{},\"point\":{},\"value\":\"{}\",\"source_mle\":\"{}\",\"g_component\":{mi},\"g_log_len\":{},\"g_suffix\":{},\"g_suffix_len\":{},\"root\":\"W/G\"}}",point(&rho),point(pt),h(*v),h(expected(*c,pt)),ml.log_len(mi),ml.suffix(mi),ml.suffix_len(mi));index+=1;ci+=1;
        }}}
    }
    for (j,(c,pt,v)) in cv[index..].iter().enumerate(){assert_eq!(*v,expected(*c,pt));let mi=codes.iter().enumerate().find(|&(i,cc)|*cc==*c&&ml.log_len(i)==pt.len()).unwrap().0;
        println!("{{\"type\":\"c3-direct\",\"id\":\"c3.direct{j}\",\"component\":{c},\"point\":{},\"value\":\"{}\",\"source_mle\":\"{}\",\"g_component\":{mi},\"g_log_len\":{},\"g_suffix\":{},\"g_suffix_len\":{},\"root\":\"W/G\"}}",point(pt),h(*v),h(expected(*c,pt)),ml.log_len(mi),ml.suffix(mi),ml.suffix_len(mi));
    }
    println!("{{\"type\":\"c3-summary\",\"retired\":{},\"log_t\":{},\"source_mle_checks\":{},\"source\":\"actual full proof transcript; VS/Regs/RAM prefix replay\"}}",proof.retired,proof.log2_t,cv.len());
    let mut bad=c3::c3_from_bytes(&wire).unwrap();let mut tape=tape_stage_from_bytes(&bad.tape_section).unwrap();
    tape.d4=tape.d4.add(F256::ONE);bad.tape_section=tape_stage_to_bytes(&tape);
    let err=c3::verify_c3_for_cycles(&vk,&input,&output,&c3::c3_to_bytes(&bad),256).unwrap_err();
    assert!(err.contains("mosaic"),"D4 must reach common PCS: {err}");
    println!("FULL C3 D4 REJECT VIA COMMON PCS: {err}");
}
fn main(){
    let args:Vec<_>=env::args().collect(); if args[1]=="--full-controls" {full_controls(&args);return;}
    let seed=core::array::from_fn(|i|i as u8);
    let p=mvm::elf::load(&fs::read(&args[1]).unwrap()).unwrap();
    let exp=mvm::virt::expand(&p).unwrap();
    let mut records=Vec::new(); let mut before=[0u64;32]; before[2]=mvm::abi::SP_INIT as u64;
    let mut out_before=0; let mut reads=0; let mut writes=0;
    let end=mvm::micro::run_micro_trace(&p,&exp,seed,256,&mut |r,s|{
        if r.row.class==mvm::rom::class_lane::ECALL {
            println!("{{\"type\":\"cpu\",\"row\":{},\"kind\":{},\"a0\":{},\"a1\":{},\"rs1v\":{},\"rs2v\":{},\"result\":{},\"tape_val\":{},\"tape_len\":{},\"counter_before\":{},\"counter_after\":{}}}",records.len(),r.ecall_kind,before[10],before[11],r.rs1v,r.rs2v,s.x[10],r.tape_val,r.tape_len,out_before,s.output.len());
            if r.ecall_kind==2 {reads+=1;} if r.ecall_kind==3 {writes+=1;}
        }
        before.copy_from_slice(s.x);out_before=s.output.len();records.push(r.clone());
    }).unwrap();
    let (retired,out)=match end {mvm::micro::MicroEnd::Halted{retired,output,..}=>(retired,output),_=>panic!("not halted")};
    let sys=protocol3::build_vs_with_records(&p,&records,&seed).unwrap();
    let layout=marith::layout::Layout::new(sys.a_rom,30,sys.log_t);
    let tape=layout.segs.iter().find(|s|s.id==marith::layout::SegId::Tape).unwrap();
    let alloc=tape.alloc.trailing_zeros() as usize;let lt=sys.log_t as usize;let code=marith::layout::SegId::Tape.code();
    let tt=build_tape_tables(&sys.w_rows,tape.base as usize,&out,sys.log_t).unwrap();
    cpu_equations(&sys,&records,&seed,&layout);
    design_factors(&tt,&records,&seed,&out);
    let mut wb=msumcheck::BitTab::zeroed((1<<alloc)*(1<<lt));
    for i in 0..wb.bits {if sys.w_rows.bit_padded(i>>alloc,tape.base as usize+(i&((1<<alloc)-1)))==1 {wb.set_bit(i);}}
    let wb=Arc::new(wb);let mut ts=Transcript::new("independent-endpoint-audit-v1");
    tape_decomposition(&wb,lt);
    let (proof,cp)=prove_tape(&tt,code,alloc,&wb,&mut ts).unwrap();
    let mut tv=Transcript::new("independent-endpoint-audit-v1");
    let cv=verify_tape(sys.log_t,tt.log_l2,tt.out_len,code,alloc,&out,&proof,&mut tv).unwrap();
    assert_eq!(cp,cv,"actual producer and verifier endpoints differ");
    assert_eq!(ts.challenge_field256(999),tv.challenge_field256(999));
    fs::write(&args[2],tape_stage_to_bytes(&proof)).unwrap();
    let extra=c3::stage_extra_lens(sys.log_t,tt.log_l2,sys.a_rom);
    let (ml,codes,_)=pcs::mosaic_layout_for(sys.a_rom,sys.log_t,&extra).unwrap();
    let lens=tape_component_lens(sys.log_t,tt.log_l2);
    let expected=|c:u32,p:&[F256]|->F256{
        if c==code {mle(&wb,p)} else {let i=lens.iter().position(|&(cc,ll)|cc==c&&ll==p.len()).unwrap();mle(&tt.bits[i],p)}
    };
    let st=TapeStage::new(sys.log_t,tt.log_l2,tt.out_len);let kinds=tape_sc_kinds(&st,alloc,code);
    let mut replay=Transcript::new("independent-endpoint-audit-v1"); let mut index=0;let mut publics=0;
    for (s,sc) in proof.scs.iter().enumerate(){
        let tabs=tape_sc_tabs(s,&st,alloc,tt.out_len,&mut replay);
        let (rho,cls)=sc_verify(&kinds[s],tape_sc_num_vars(s,&st,alloc),0,F256::ZERO,dom::TWIST,&tabs,sc,&mut replay,None).unwrap();
        let mut flat=0;let mut pi=0;let mut ci=0;
        for (pr,prod) in kinds[s].iter().enumerate(){ for (f,k) in prod.iter().enumerate(){
            match k {
                FacKind::Base(c,pos)=>{
                    let pt:Vec<_>=pos.iter().map(|&i|rho[i]).collect();let value=sc.finals[flat];
                    assert_eq!(cls[ci],(*c,pt.clone(),value));assert_eq!(cv[index],cls[ci]);
                    assert_eq!(value,expected(*c,&pt),"direct source table mismatch");
                    let mi=codes.iter().enumerate().find(|&(i,cc)|*cc==*c&&ml.log_len(i)==pt.len()).unwrap().0;
                    println!("{{\"type\":\"leaf\",\"id\":\"sc{s}.p{pr}.f{f}\",\"index\":{index},\"stage\":{s},\"product\":{pr},\"factor\":{f},\"component\":{c},\"positions\":{pos:?},\"rho\":{},\"point\":{},\"value\":\"{}\",\"source_mle\":\"{}\",\"g_component\":{mi},\"g_log_len\":{},\"g_suffix\":{},\"g_suffix_len\":{},\"root\":\"W/G\"}}",point(&rho),point(&pt),h(value),h(expected(*c,&pt)),ml.log_len(mi),ml.suffix(mi),ml.suffix_len(mi));
                    index+=1;ci+=1;
                },
                FacKind::Public=>{let value=tabs[pi].eval(&rho);assert_eq!(value,sc.finals[flat]);
                    println!("{{\"type\":\"public\",\"id\":\"sc{s}.p{pr}.f{f}\",\"stage\":{s},\"public_index\":{pi},\"rho\":{},\"value\":\"{}\",\"root\":\"verifier-public-evaluation\"}}",point(&rho),h(value));pi+=1;publics+=1;},
                _=>panic!("unregistered Derived/ROM endpoint in current tape"),
            } flat+=1;
        }}
    }
    for (j,(c,pt,v)) in cv[index..].iter().enumerate(){
        assert_eq!(*v,expected(*c,pt));
        let mi=codes.iter().enumerate().find(|&(i,cc)|*cc==*c&&ml.log_len(i)==pt.len()).unwrap().0;
        println!("{{\"type\":\"direct\",\"id\":\"direct{j}\",\"index\":{},\"component\":{c},\"point\":{},\"value\":\"{}\",\"source_mle\":\"{}\",\"g_component\":{mi},\"g_log_len\":{},\"g_suffix\":{},\"g_suffix_len\":{},\"root\":\"W/G\"}}",index+j,point(pt),h(*v),h(expected(*c,pt)),ml.log_len(mi),ml.suffix(mi),ml.suffix_len(mi));
    }
    let mut rejects=0;
    for which in 0..3 {let mut bad=tape_stage_from_bytes(&tape_stage_to_bytes(&proof)).unwrap();
        match which {0=>bad.scs[0].rounds[0][0]=bad.scs[0].rounds[0][0].add(F256::ONE),1=>{bad.scs[0].finals.pop();},_=>bad.scs[0].finals[0]=bad.scs[0].finals[0].add(F256::ONE)}
        assert!(verify_tape(sys.log_t,tt.log_l2,tt.out_len,code,alloc,&out,&bad,&mut Transcript::new("independent-endpoint-audit-v1")).is_err());rejects+=1;
    }
    // D4 has no local semantic validation; PCS must authenticate BOTH paired claims.
    let mut changed=tape_stage_from_bytes(&tape_stage_to_bytes(&proof)).unwrap();changed.d4=changed.d4.add(F256::ONE);
    let changed=verify_tape(sys.log_t,tt.log_l2,tt.out_len,code,alloc,&out,&changed,&mut Transcript::new("independent-endpoint-audit-v1")).unwrap();
    assert_eq!(changed.len(),cv.len());assert!(changed.iter().any(|(c,p,v)|*v!=expected(*c,p)));
    println!("{{\"type\":\"summary\",\"retired\":{retired},\"virtual_rows\":{},\"log_t\":{},\"log_l2\":{},\"a_rom\":{},\"reads\":{reads},\"writes\":{writes},\"output_hex\":\"{}\",\"base_occurrences\":{index},\"direct\":{},\"public_finals\":{publics},\"native_local_rejections\":{rejects},\"d4_local_accept_requires_pcs\":true,\"source_mle_checks\":{},\"wire_bytes\":{}}}",records.len(),sys.log_t,tt.log_l2,sys.a_rom,out.iter().map(|b|format!("{b:02x}")).collect::<String>(),cv.len()-index,cv.len(),tape_stage_to_bytes(&proof).len());
    eprintln!("CURRENT ENDPOINT SOURCE/MLE PASS");
}
