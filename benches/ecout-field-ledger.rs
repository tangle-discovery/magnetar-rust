//! Source-bound ECOUT diagnostic. Link the current production rlibs; no proof
//! acceptance or complete security claim is inferred from local/host checks.
use marith::{cols::Cols, layout::{Layout, SegId}, r1cs::ZCols, visa::{alu_bits as ab, MachineConfig}};
use mfield::tower256::F256;
use mhash::Transcript;
use mprove::memwire256::*;
use mprove::memshape256::{Factor,Product,TableFactor,SumcheckInstance,OnehotSc};
use std::{env, fs};
pub use marith::{cols,constraints,layout,r1cs,s1,visa};
pub use mprove::{memshape256,memstages,memwire256};
#[path="../artifacts/proof-size-d/ecout-field-ledger/repair-v1/source/ecout_constraints.rs"]
mod repair_range;
mod repair_read {
    include!("../artifacts/proof-size-d/ecout-field-ledger/repair-v1/source-read.rs");
    include!("../artifacts/proof-size-d/ecout-field-ledger/repair-v1/source-factors.rs");
    pub fn audit_prefix(t:&mut Transcript,l:&marith::layout::Layout)->Vec<F256>{prefix(t,&[0;32],l).unwrap()}
    pub fn audit_bits(t:&mut Transcript,v:&[F256])->Vec<F256>{bit_weights(t,v).unwrap()}
    pub fn audit_leaves(l:&marith::layout::Layout,m:&MosaicLayout,c:&[u32],r:&[F256],q:&[F256],rho:&[F256],v:&[F256],f:&[F256])->Vec<GLeaf>{leaves(l,m,c,r,q,rho,v,f).unwrap()}
}
type K=F256;
include!("../artifacts/proof-size-d/ecout-field-ledger/source-registry.rs");

fn field(v: F256) -> String {
    v.canonical_bytes().iter().map(|x| format!("{x:02x}")).collect()
}
fn point(v: &[F256]) -> String {
    format!("[{}]", v.iter().map(|x| format!("\"{}\"",field(*x))).collect::<Vec<_>>().join(","))
}
fn entries<T: Copy + Into<u128>>(v: &[(u32,T)]) -> String {
    format!("[{}]",v.iter().map(|(c,k)|format!("[{c},\"{:032x}\"]",(*k).into())).collect::<Vec<_>>().join(","))
}
fn rows<T: Copy + Into<u128>>(relation: &str, mats: &r1cs::SparseR1cs<T>, reg: &marith::constraints::ConstraintRegistry) {
    for r in &mats.rows {
        let info=reg.info(r.id).unwrap();
        println!("{{\"type\":\"matrix_row\",\"relation\":\"{relation}\",\"id\":{},\"name\":{:?},\"a\":{},\"b\":{},\"c\":{}}}",r.id,info.name,entries(&r.a),entries(&r.b),entries(&r.c));
    }
}
fn schedule(name: &str, sc: &mprove::memshape256::SumcheckProof, inst: &SumcheckInstance) {
    let honest:Vec<_>=sc.rounds.iter().map(|r|r.0.len()-1).collect();
    let d:Vec<_>=(0..inst.num_vars).map(|v|round_degree(inst,v)).collect();
    assert_eq!(honest.len(),d.len());
    assert!(honest.iter().zip(&d).all(|(x,y)|x<=y));
    println!("{{\"type\":\"register_sumcheck\",\"name\":{name:?},\"arithmetic_field\":\"GF(2^256)\",\"verifier_degree_caps\":{d:?},\"honest_coefficient_degrees\":{honest:?}}}");
}
fn geometry(a: u32,n: u32,h: u32,ramlog: u32) {
    let extra=mprove::c3::stage_extra_lens(n,h,a);
    let (ml,codes,l)=mprove::pcs::mosaic_layout_for(a,n,&extra).unwrap();
    let width=marith::visa::FetchOfs::new(a).width_total;
    let romlog=(a+width.next_power_of_two().trailing_zeros()).max(13)-7;
    let mut statements=Vec::new();
    for (i,log) in [l as u32-7,romlog,ramlog].iter().enumerate() {
        let p=if i==0 {mpcs::params::params_for_log_len(*log)} else {mpcs::params::params_for_log_len_lagrange(*log)};
        println!("{{\"type\":\"joint_top\",\"oracle\":{i},\"packed_log\":{log},\"dims\":{:?},\"queries\":{},\"log_inv_rate\":{}}}",p.dims.iter().map(|(a,b)|vec![*a,*b]).collect::<Vec<_>>(),p.queries,p.log_inv_rate);
        statements.push(mpcs::evalarg::total::Statement{label:i as u32,point:vec![F256::ZERO;*log as usize],root:[0;32],value:F256::ZERO,params:p});
    }
    let terminal=mprove::pcs::total::terminal_parameters(a,n,&extra,romlog,ramlog).unwrap();
    let levels=mprove::pcs::total::check_query_budget(a,n,&extra,romlog,ramlog).unwrap();
    let codec=mpcs::evalarg::total::byte_breakdown(&statements).unwrap();
    println!("{{\"type\":\"joint_terminal\",\"dims\":{:?},\"queries\":{},\"log_inv_rate\":{},\"partial_levels_total\":{levels}}}",terminal.dims.iter().map(|(a,b)|vec![*a,*b]).collect::<Vec<_>>(),terminal.queries,terminal.log_inv_rate);
    println!("{{\"type\":\"geometry\",\"a_rom\":{a},\"log_t\":{n},\"log_output\":{h},\"ram_packed_log\":{ramlog},\"G_vars\":{l},\"G_components\":{},\"exact_joint_codec_model\":{},\"scope\":\"current construction geometry; no prover timing or measured proof\"}}",codes.len(),codec.total);
    for (i,code) in codes.iter().enumerate() {
        println!("{{\"type\":\"G_component\",\"index\":{i},\"code\":{code},\"log_len\":{},\"suffix\":{},\"suffix_len\":{}}}",ml.log_len(i),ml.suffix(i),ml.suffix_len(i));
    }
}
fn charge(name: &str, degree: usize, multiplicity: usize, support_delta: usize) {
    println!("{{\"type\":\"register_nonSC\",\"name\":{name:?},\"arithmetic_field\":\"GF(2^256)\",\"degree\":{degree},\"multiplicity\":{multiplicity},\"support_delta\":{support_delta},\"scope\":\"conditional fixed-polynomial public-coin charge\"}}");
}
fn repair_cpu_geometry(a:u32,n:u32) {
    let l=Layout::new(a,30,n);let c=Cols::new(l.clone());let z=ZCols::new(a,l.total_cols());
    let mut s=marith::s1::build_s1(&c,&MachineConfig::FULL,&z);
    let old=s.mats.num_rows();
    let before=mprove::protocol3::convert_marith(&mprove::protocol3::widen_s1(&s.mats),&z).unwrap();
    repair_range::extend_s1(&mut s,&c,&z).unwrap();
    let after=mprove::protocol3::convert_marith(&mprove::protocol3::widen_s1(&s.mats),&z).unwrap();
    println!("{{\"type\":\"repair_CPU_geometry\",\"a_rom\":{a},\"log_t\":{n},\"before_rows\":{old},\"after_rows\":{},\"before_log_m\":{},\"after_log_m\":{},\"w_columns\":{},\"retirement_delta\":0,\"trace_row_delta\":0,\"new_G_tables\":0}}",s.mats.num_rows(),before.log_m,after.log_m,l.total_cols());
}
fn repair_audit(l:&Layout,c:&Cols,z:&ZCols,mut s:marith::s1::S1,trace:&marith::trace::Trace,recs:&[mvm::micro::StepRecord],seed:&[u8;32],retired:u32,output:&[u8]) {
    let n=l.log_t as usize;let old=s.mats.num_rows();
    repair_range::extend_s1(&mut s,c,z).unwrap();
    let xb:Vec<_>=seed.iter().flat_map(|v|(0..8).map(move |i|(v>>i)&1)).collect();
    let mut checked=0;
    for u in 0..trace.w_bits.rows() {
        let zz=r1cs::build_z(&trace.w_bits.to_row_bytes(u),&xb);
        for row in &s.mats.rows[old..]{assert!(r1cs::check_row(row,&zz,&zz).is_ok());checked+=1;}
    }
    for row in &s.mats.rows[old..] {
        println!("{{\"type\":\"repair_row\",\"id\":{},\"name\":{:?},\"a\":{},\"b\":{},\"c\":{}}}",row.id,s.reg.info(row.id).unwrap().name,entries(&row.a),entries(&row.b),entries(&row.c));
    }
    let extra=mprove::c3::stage_extra_lens(l.log_t,output.len().max(1).next_power_of_two().trailing_zeros(),l.a_rom);
    let (ml,codes,gl)=mprove::pcs::mosaic_layout_for(l.a_rom,l.log_t,&extra).unwrap();
    let regs=build_mem_witness(recs,l.log_t).regs;
    let p=TwistStageParams{a:REGS_A,d:REGS_D,n,p:2,log_words:0,regs:true,inc_code:AUX_INC_REGS,prior_row_low:false};
    let aux=build_twist_aux(&regs,&p);
    let mut ts=Transcript::new("ECOUT/source-ledger/diagnostic-points/v1");
    // No commitment or reduction proof is manufactured here. Root is a
    // placeholder and rho is an arbitrary diagnostic point; the gate rejects.
    let r=repair_read::audit_prefix(&mut ts,l);let er=mpoly::eq_table256(&r);
    let values:Vec<_>=(0..64).map(|bit|er.iter().enumerate().fold(F256::ZERO,|a,(u,e)|if trace.w_bits.bit(u,c.a(ab::EC_A1,bit) as usize)==1{a.add(*e)}else{a})).collect();
    let q=repair_read::audit_bits(&mut ts,&values);
    let rho:Vec<_>=(0..n).map(|_|ts.challenge_field256(mhash::dom::TWIST)).collect();
    let mut finals=vec![mprove::memshape256::lt_mle(&rho,&r),F256::ZERO,F256::ZERO,F256::ZERO];
    let proto=repair_read::audit_leaves(l,&ml,&codes,&r,&q,&rho,&values,&finals);
    for (i,leaf) in proto.iter().enumerate().skip(64) {
        let src=aux.iter().find(|(code,b)|*code==leaf.code&&b.bits==(1usize<<leaf.point.len())).unwrap();
        let table:Vec<_>=(0..src.1.bits).map(|k|mfield::K(src.1.bit(k) as u128)).collect();
        finals[i-63]=mpoly::mle_eval256(&table,&leaf.point);
    }
    let leaves=repair_read::audit_leaves(l,&ml,&codes,&r,&q,&rho,&values,&finals);
    let mut aliases=0;let mut misroutes=0;
    for (i,leaf) in leaves.iter().enumerate() {
        let matches:Vec<_>=codes.iter().enumerate().filter(|(k,v)|**v==leaf.code&&ml.log_len(*k)==leaf.point.len()).map(|(k,_)|k).collect();
        if matches.len()!=1 {aliases+=1;}if matches[0]!=leaf.component{misroutes+=1;}
        println!("{{\"type\":\"repair_leaf\",\"occurrence\":{i},\"component\":{},\"code\":{},\"point\":{},\"value\":\"{}\",\"G_vars\":{gl},\"suffix\":{},\"suffix_len\":{},\"code_length_candidates\":{matches:?}}}",leaf.component,leaf.code,point(&leaf.point),field(leaf.value),ml.suffix(leaf.component),ml.suffix_len(leaf.component));
    }
    let product=repair_read::audit_source_product(n);
    let degrees:Vec<_>=(0..n).map(|v|product.iter().filter(|f|match f{msumcheck::CFactor::Tab{pos,..}=>pos.contains(&v),_=>panic!("new source factor needs review")}).count()).collect();
    let caps=repair_read::audit_source_caps(n);assert_eq!(degrees,caps);
    let shape=repair_read::ReadProof{a1_values:values,sumcheck:memstages::ScProof{rounds:caps.iter().map(|d|vec![F256::ZERO;d+1]).collect(),finals}};
    let wire=repair_read::to_bytes(&shape,n).unwrap();let decoded=repair_read::from_bytes(&wire,n).unwrap();
    assert_eq!(decoded.a1_values,shape.a1_values);
    println!("{{\"type\":\"repair_degree_support\",\"cycle_coordinates\":{},\"bit_coordinates\":{},\"factor_degrees\":{degrees:?},\"verifier_caps\":{caps:?},\"arithmetic_field\":\"GF(2^256)\",\"wire_shape_bytes\":{},\"wire_scope\":\"codec shape only; no proof validity asserted\"}}",r.len(),q.len(),wire.len());
    for bit in 0..64 {
        let refs:Vec<_>=s.mats.rows.iter().filter(|row|row.a.iter().chain(&row.b).chain(&row.c).any(|x|x.0==c.a(ab::EC_A1,bit))).map(|row|row.id).collect();
        println!("{{\"type\":\"repair_a1_path\",\"bit\":{bit},\"CPU_rows\":{refs:?},\"fixed_read_occurrence\":{bit},\"register\":11,\"initial_value\":0,\"scope\":\"staged reduction requires all67 leaves at early common G\"}}");
    }
    repair_cpu_geometry(l.a_rom,l.log_t);
    println!("{{\"type\":\"repair_summary\",\"retired\":{retired},\"rows\":{},\"log_t\":{n},\"a_rom\":{},\"out_bytes\":{},\"added_rows\":{},\"new_row_checks\":{checked},\"leaves\":{},\"ambiguous_code_length_leaves\":{aliases},\"wrong_first_match_leaves\":{misroutes},\"new_read_ports\":0,\"new_trace_rows\":0,\"new_columns\":0,\"cryptographic_gate\":\"REJECT_UNINTEGRATED\",\"diagnostic_root\":\"placeholder; no commitment supplied\",\"history_point\":\"arbitrary diagnostic; actual verification uses sumcheck rho\"}}",recs.len(),l.a_rom,output.len(),s.mats.num_rows()-old,leaves.len());
}
fn main() {
    let arg: Vec<_>=env::args().collect();
    if arg.get(1).map(String::as_str)==Some("--geometry") {
        geometry(arg[2].parse().unwrap(),arg[3].parse().unwrap(),arg[4].parse().unwrap(),arg[5].parse().unwrap());
        return;
    }
    if arg.get(1).map(String::as_str)==Some("--repair-geometry") {
        let a=arg[2].parse().unwrap();let n=arg[3].parse().unwrap();repair_cpu_geometry(a,n);
        geometry(a,n,arg[4].parse().unwrap(),arg[5].parse().unwrap());return;
    }
    let bytes=fs::read(&arg[1]).unwrap();
    let prog=mvm::elf::load(&bytes).unwrap();
    let exp=mvm::virt::expand(&prog).unwrap();
    if arg.get(2).map(String::as_str)==Some("--execute") {
        let cap=arg.get(3).map(|s|s.parse().unwrap()).unwrap_or(256);
        let end=mvm::micro::run_micro_with_retired_budget_from(&prog,&exp,std::array::from_fn(|i|i as u8),4096,cap,exp.entry_micro_pc,&mut |_|{});
        match end {
            Ok(mvm::micro::MicroEnd::Halted{cycles,retired,output}) => println!("{{\"outcome\":\"halted\",\"cycles\":{cycles},\"retired\":{retired},\"output_hex\":\"{}\"}}",output.iter().map(|x|format!("{x:02x}")).collect::<String>()),
            Ok(mvm::micro::MicroEnd::NotHalted{cycles,retired,..}) => println!("{{\"outcome\":\"not_halted\",\"cycles\":{cycles},\"retired\":{retired}}}"),
            Err(e) => println!("{{\"outcome\":\"fault\",\"fault\":{:?}}}",format!("{e:?}")),
        }
        return;
    }
    let rom=mvm::rom::Rom::build(&exp);
    let seed: [u8;32]=std::array::from_fn(|i|i as u8);
    let mut recs=Vec::new();
    let end=mvm::micro::run_micro_with_retired_budget_from(&prog,&exp,seed,4096,256,exp.entry_micro_pc,&mut |r|recs.push(r.clone())).unwrap();
    let (cycles, retired, output)=match end {
        mvm::micro::MicroEnd::Halted{cycles,retired,output}=>(cycles,retired,output),
        x=>panic!("fixture must halt inside exact ceiling: {x:?}"),
    };
    let len=recs.len().next_power_of_two();
    while recs.len()<len { recs.push(mvm::micro::halted_record(exp.halt_micro_pc(),retired)); }
    let n=len.trailing_zeros();
    let layout=Layout::new(exp.a_rom,30,n);
    let cols=Cols::new(layout.clone());
    let zc=ZCols::new(exp.a_rom,layout.total_cols());
    let s1=marith::s1::build_s1(&cols,&MachineConfig::FULL,&zc);
    let s2=marith::s2::build_s2(&cols,&MachineConfig::FULL,&zc);
    let trace=marith::trace::build_trace(&recs,&seed,layout.clone());
    if arg.get(2).map(String::as_str)==Some("--repair-ledger") {
        repair_audit(&layout,&cols,&zc,s1,&trace,&recs,&seed,retired,&output);return;
    }
    let xb:Vec<u8>=seed.iter().flat_map(|v|(0..8).map(move |i|(v>>i)&1)).collect();
    let mut checks=0;
    for u in 0..len {
        let z=r1cs::build_z(&trace.w_bits.to_row_bytes(u),&xb);
        for r in &s1.mats.rows { assert!(r1cs::check_row(r,&z,&z).is_ok(),"s1 row {} cycle {u}",r.id);checks+=1; }
        for r in &s2.mats.rows { assert!(r1cs::check_row(r,&z,&z).is_ok(),"s2 row {} cycle {u}",r.id);checks+=1; }
    }
    rows("s1",&s1.mats,&s1.reg);rows("s2",&s2.mats,&s2.reg);
    for bit in 0..64 {
        let col=cols.a(ab::EC_A1,bit);
        let refs1:Vec<_>=s1.mats.rows.iter().filter(|r|r.a.iter().chain(&r.b).chain(&r.c).any(|x|x.0==col)).map(|r|r.id).collect();
        let refs2:Vec<_>=s2.mats.rows.iter().filter(|r|r.a.iter().chain(&r.b).chain(&r.c).any(|x|x.0==col)).map(|r|r.id).collect();
        println!("{{\"type\":\"a1_bit\",\"bit\":{bit},\"column\":{col},\"s1_rows\":{refs1:?},\"s2_rows\":{refs2:?}}}");
    }
    for (u,r) in recs.iter().enumerate().filter(|(_,r)|r.ecall_kind!=0) {
        println!("{{\"type\":\"ecall_row\",\"row\":{u},\"kind\":{},\"rom_rs1\":{},\"rom_rs2\":{},\"retire\":{},\"tape_len\":{}}}",r.ecall_kind,r.row.rs1,r.row.rs2,r.row.retire,r.tape_len);
    }
    for (i,r) in rom.rows.iter().enumerate() {
        if r.class==mvm::rom::class_lane::ECALL {
            println!("{{\"type\":\"ecall_rom\",\"row\":{i},\"rs1\":{},\"rs2\":{},\"rd\":{},\"retire\":{}}}",r.rs1,r.rs2,r.rd,r.retire);
        }
    }
    let w=build_mem_witness(&recs,n);
    let mut params=TwistStageParams{a:REGS_A,d:REGS_D,n:n as usize,p:w.regs.read_addrs.len(),log_words:0,regs:true,inc_code:AUX_INC_REGS,prior_row_low:false};
    let codes=vec![SegId::Rs1v.code(),SegId::Rs2v.code(),SegId::Rdv.code()];
    let mut tp=Transcript::new("ECOUT/field-ledger/v1");
    let proved=twist_stage_prove(&mut tp,&w.regs,&params,&[],codes.clone());
    let mut tv=Transcript::new("ECOUT/field-ledger/v1");
    let claims=twist_stage_verify(&mut tv,&params,&codes,&proved.proof).unwrap();
    let (a,d,nn)=(params.a,params.d,params.n);let zero=vec![K::ZERO;nn];
    for (i,s) in proved.proof.i2.iter().enumerate(){schedule(&format!("I2/{i}"),&s.sc,&i2_inst_v(a,d,nn,&zero,K::ZERO));}
    schedule("I3",&proved.proof.i3.sc,&i3_inst_v(a,d,nn,&zero,K::ZERO));
    for (i,s) in proved.proof.i1.iter().enumerate(){schedule(&format!("I1/{i}"),&s.sc,&i1_inst_v(a,d,nn,&vec![K::ZERO;a],K::ZERO));}
    for (i,v) in proved.proof.onehot.iter().enumerate(){for(j,s)in v.iter().enumerate(){schedule(&format!("onehot/{i}/{j}"),&s.sc.sc,&onehot_spec(nn,s));}}
    for (i,v) in proved.proof.nonempty.iter().enumerate(){for(j,s)in v.iter().enumerate(){schedule(&format!("nonempty/{i}/{j}"),&s.sc,&nonempty_spec(a/d,nn));}}
    for (i,s) in proved.proof.bitbind.iter().enumerate(){schedule(&format!("bitbind/{i}"),&s.sc.sc,&bitbind_inst_v(a,d,nn,&zero,K::ZERO));}
    charge("prior_weights",proved.proof.q.len()+proved.proof.r_j.len(),proved.proof.prior.len(),0);
    let oh_count=proved.proof.onehot.iter().map(Vec::len).sum();
    let collision_address:usize=proved.proof.onehot.iter().flatten().map(|s|3*s.r.len()).sum();
    charge("collision_address",collision_address,1,2);
    charge("collision_cycle",nn,oh_count,0);
    charge("nonempty_cycle",nn,proved.proof.nonempty.iter().map(Vec::len).sum(),0);
    charge("bitbind_cycle",nn,proved.proof.bitbind.len(),0);
    charge("bitbind_independent_gamma",1,proved.proof.bitbind.len(),0);
    assert_eq!(claims.len(),proved.claims.len());
    for (i,c) in claims.iter().enumerate() {
        assert_eq!((c.code,&c.point,c.value),(proved.claims[i].code,&proved.claims[i].point,proved.claims[i].value));
        println!("{{\"type\":\"register_leaf\",\"occurrence\":{i},\"code\":{},\"point\":{},\"value\":\"{}\"}}",c.code,point(&c.point),field(c.value));
    }
    let param_p2=params.p;params.p=3;
    let rejection=twist_stage_verify(&mut Transcript::new("ECOUT/field-ledger/v1"),&params,&codes,&proved.proof).err().expect("p3 parameter control must reject");
    println!("{{\"type\":\"parameter_control\",\"p\":3,\"rejected\":true,\"reason\":{rejection:?},\"scope\":\"unsupported geometry; not a false-proof demo\"}}");
    // Geometry comes from the current production C3 helper and an input-free
    // preprocess. No full proof and no synthetic p3/expanded-row price is used.
    let pp=mprove::preprocess::preprocess(&prog).unwrap();
    let h=output.len().max(1).next_power_of_two().trailing_zeros();
    let extra=mprove::c3::stage_extra_lens(n,h,exp.a_rom);
    let (ml,gcodes,l)=mprove::pcs::mosaic_layout_for(exp.a_rom,n,&extra).unwrap();
    let romlog=(exp.a_rom+pp.vk.cols_rom.next_power_of_two().trailing_zeros()).max(13)-7;
    let ramlog=pp.vk.log_words_ram-1;
    let terminal=mprove::pcs::total::terminal_parameters(exp.a_rom,n,&extra,romlog,ramlog).unwrap();
    let levels=mprove::pcs::total::check_query_budget(exp.a_rom,n,&extra,romlog,ramlog).unwrap();
    let subcubes=layout.seg_subcubes();
    for (family,base,width) in [("EC_A1",cols.a(ab::EC_A1,0),64),("Tape128",cols.tape,128)] {
        for bit in 0..width {
            let col=base+bit;
            let (ci,sc)=subcubes.iter().enumerate().find(|(_,sc)|(sc.start..sc.start+(1<<sc.log_len)).contains(&(col as u64))).unwrap();
            println!("{{\"type\":\"CPU_G_column\",\"family\":\"{family}\",\"bit\":{bit},\"column\":{col},\"component\":{ci},\"component_code\":{},\"column_offset_in_subcube\":{},\"column_vars\":{},\"local_vars\":{},\"G_vars\":{l},\"suffix\":{},\"suffix_len\":{},\"scope\":\"deterministic committed placement; no register authentication implied\"}}",sc.id.unwrap().code(),col as u64-sc.start,sc.log_len,ml.log_len(ci),ml.suffix(ci),ml.suffix_len(ci));
        }
    }
    for (i,c) in claims.iter().enumerate() {
        let matches:Vec<_>=gcodes.iter().enumerate().filter(|(k,code)|**code==c.code && ml.log_len(*k)==c.point.len()).collect();
        assert_eq!(matches.len(),1,"ambiguous or absent register G leaf");
        let k=matches[0].0;
        println!("{{\"type\":\"register_G_lift\",\"occurrence\":{i},\"component\":{k},\"code\":{},\"local_vars\":{},\"G_vars\":{l},\"suffix\":{},\"suffix_len\":{}}}",c.code,c.point.len(),ml.suffix(k),ml.suffix_len(k));
    }
    let logs=[l as u32-7,romlog,ramlog];
    for (i,log) in logs.iter().enumerate() {
        let p=if i==0 {mpcs::params::params_for_log_len(*log)} else {mpcs::params::params_for_log_len_lagrange(*log)};
        println!("{{\"type\":\"joint_top\",\"oracle\":{i},\"packed_log\":{log},\"dims\":{:?},\"queries\":{},\"log_inv_rate\":{}}}",p.dims.iter().map(|(a,b)|vec![*a,*b]).collect::<Vec<_>>(),p.queries,p.log_inv_rate);
    }
    println!("{{\"type\":\"joint_terminal\",\"dims\":{:?},\"queries\":{},\"log_inv_rate\":{},\"partial_levels_total\":{levels}}}",terminal.dims.iter().map(|(a,b)|vec![*a,*b]).collect::<Vec<_>>(),terminal.queries,terminal.log_inv_rate);
    println!("{{\"type\":\"columns\",\"emit3\":{},\"a1\":{},\"rs1v\":{},\"rs2v\":{},\"tape\":{},\"one\":{}}}",cols.fl(marith::layout::flags_bits::ECALL_OH+marith::visa::ecall_kind::WRITE_OUTPUT),cols.a(ab::EC_A1,0),cols.rs1v,cols.rs2v,cols.tape,zc.one);
    println!("{{\"type\":\"summary\",\"retired\":{retired},\"virtual_cycles_before_padding\":{cycles},\"trace_rows\":{len},\"log_t\":{n},\"a_rom\":{},\"rom_rows\":{},\"rom_width\":{},\"w_columns\":{},\"s1_rows\":{},\"s2_rows\":{},\"local_checks\":{checks},\"register_p\":{param_p2},\"register_leaves\":{},\"output_hex\":\"{}\",\"cryptographic_gate\":\"OPEN\"}}",exp.a_rom,rom.rows.len(),cols.f.width_total,layout.total_cols(),s1.mats.num_rows(),s2.mats.num_rows(),claims.len(),output.iter().map(|x|format!("{x:02x}")).collect::<String>());
    println!("ECOUT_NATIVE_EXTRACTION_PASS; cryptographic_gate=OPEN; host_checks_never_close_authentication");
}
