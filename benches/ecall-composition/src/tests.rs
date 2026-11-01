use super::{ecall_a1, memory_construction as mem4, memwire256 as tw};
use marith::layout::{Layout, SegId};
use mfield::{tower256::F256 as F, K};
use mhash::{dom, Transcript};
use mprove::{memstages as tape, pcs, protocol3 as vs};
use std::sync::Arc;
type Claim = (u32, Vec<F>, F);
fn claims(xs: &[tw::StageClaim]) -> Vec<Claim> {
    xs.iter().map(|x| (x.code, x.point.clone(), x.value)).collect()
}
fn eq_claims(a: &[Claim], b: &[Claim]) { assert_eq!(a, b); }
fn hex(bytes: &[u8]) -> String {bytes.iter().map(|x|format!("{x:02x}")).collect()}
fn addi(rd: u32, rs: u32, imm: u32) -> u32 { (imm << 20) | (rs << 15) | (rd << 7) | 0x13 }
pub(super) fn fixture() -> mvm::elf::Program {
    // A high x11 bit is legal between outputs, and must survive until an
    // explicit overwrite. Read a full input word so emitted a0 has high bits.
    let mut words = vec![addi(11, 0, 1), (63 << 20) | (11 << 15) | (1 << 12) | (11 << 7) | 0x13,
        addi(17, 0, 2), addi(10, 0, 0), 0x73, addi(17, 0, 3)];
    for length in 1..=8 { words.extend([addi(11, 0, length), 0x73]); }
    words.extend([addi(10, 0, 0), addi(17, 0, 93), 0x73]);
    let code = words.iter().flat_map(|x| x.to_le_bytes()).collect();
    mvm::elf::load(&mvm::elf::testutil::build_test_elf(0x1000,
        &[(0x1000, mvm::elf::PF_R | mvm::elf::PF_X, code)])).unwrap()
}
pub(super) fn prefix(vk: &mprove::Vk, root: &[u8;32], input: &[u8;32], output: &[u8],
          layout: &Layout, extra: &[(u32,usize)]) -> Transcript {
    let mut ts = Transcript::new("ecall-composition-e/MEM4-A1-tape-scan/common-PCS/v1");
    ts.absorb_bytes(dom::PROOF_INIT, &vk.to_bytes());
    ts.absorb_bytes(dom::PROOF_INIT, input);
    ts.absorb_bytes(dom::PROOF_INIT, output);
    for n in [layout.a_rom, layout.a_ram, layout.log_t, 4096, 149, 3] { ts.absorb_u32(dom::PROOF_INIT,n); }
    for &(code,len) in extra { ts.absorb_u32(dom::PROOF_INIT,code); ts.absorb_u32(dom::PROOF_INIT,len as u32); }
    ts.absorb_bytes(dom::PCS, root);
    ts
}
pub(super) fn source(c: &Claim, layout: &Layout, rows: &mspartan::WitnessBits,
          extra: &[(u32,msumcheck::BitTab)]) -> F {
    let cubes = layout.seg_subcubes();
    let cube = if c.0 & ecall_a1::EXACT_COMPONENT != 0 {
        Some(cubes[(c.0 & !ecall_a1::EXACT_COMPONENT) as usize].clone())
    } else { cubes.into_iter().find(|s| s.id.map(|i|i.code())==Some(c.0)
        && s.log_len as usize + layout.log_t as usize == c.1.len()) };
    let mut table = if let Some(cube) = cube {
        let width = 1usize << cube.log_len;
        (0..rows.rows()*width).map(|i| F::from_k(K(rows.bit_padded(i/width,
            cube.start as usize+i%width) as u128))).collect::<Vec<_>>()
    } else {
        let (_,bits) = extra.iter().find(|(code,b)|*code==c.0 && b.bits==1usize<<c.1.len())
            .expect("every residual has an existing source");
        (0..bits.bits).map(|i| if bits.bit(i) {F::ONE} else {F::ZERO}).collect()
    };
    for &r in &c.1 {
        for i in 0..table.len()/2 { table[i]=table[2*i]*(F::ONE+r)+table[2*i+1]*r; }
        table.truncate(table.len()/2);
    }
    table[0]
}

#[test]
#[cfg(not(feature = "virtual-memory-owner"))]
fn mem4_a1_range_tape_scan_one_common_pcs_and_complete_residual_inventory() {
    let program=fixture();
    let input=std::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(129));
    let exp=mvm::virt::expand(&program).unwrap();
    let records=vs::run_guest(&program,&exp,input,4096).unwrap();
    let sys=vs::build_vs_with_records(&program,&records,&input).unwrap();
    let layout=Layout::new(sys.a_rom,30,sys.log_t);
    let output:Vec<_>=records.iter().filter(|r|r.tape_len>0)
        .flat_map(|r|r.tape_val.to_le_bytes()[..r.tape_len as usize].to_vec()).collect();
    let expected:Vec<_>=(1..=8).flat_map(|n|input[..n].to_vec()).collect();
    assert_eq!(output,expected);
    let n=sys.log_t as usize;
    let regs=tw::build_mem_witness(&records,sys.log_t).regs;
    let params=tw::TwistStageParams{a:6,d:2,n,p:2,log_words:0,regs:true,
        inc_code:tw::AUX_INC_REGS,prior_row_low:false};
    let codes=vec![SegId::Rs1v.code(),SegId::Rs2v.code(),SegId::Rdv.code()];
    let tt=tape::build_tape_tables(&sys.w_rows,layout.col_base(SegId::Tape) as usize,&output,sys.log_t).unwrap();
    let tape_alloc=layout.alloc_width(SegId::Tape).trailing_zeros() as usize;
    let mut tb=msumcheck::BitTab::zeroed(1usize<<(tape_alloc+n));
    for i in 0..tb.bits { if sys.w_rows.bit_padded(i>>tape_alloc,
        layout.col_base(SegId::Tape) as usize+(i&((1<<tape_alloc)-1)))==1 {tb.set_bit(i);} }
    let scan=mmem::twist::TwistTrace{a:1,n,read_addrs:vec![vec![0;1<<n]],
        write_addrs:vec![0;1<<n],incs:tt.f_off.iter().zip(&tt.f_offs).map(|(a,b)|(a.0^b.0) as u64).collect(),m0:vec![0;2]};
    let sp=tw::TwistStageParams{a:1,d:1,n,p:1,log_words:0,regs:false,
        inc_code:tw::AUX_INC_SCAN,prior_row_low:true};
    let scodes=vec![tape::AUX_OFFW,tape::AUX_OFFSW];
    let mut extras:Vec<_>=tape::tape_component_lens(sys.log_t,tt.log_l2).into_iter()
        .zip(&tt.bits).map(|((code,_),bits)|(code,(**bits).clone())).collect();
    extras.extend(tw::build_twist_aux(&regs,&params));
    extras.extend(tw::build_twist_aux(&scan,&sp));
    let lens:Vec<_>=extras.iter().map(|(c,b)|(*c,b.bits.trailing_zeros() as usize)).collect();
    let prepared=pcs::prepare_pcs(&sys.w_rows,sys.a_rom,sys.log_t,extras.iter()
        .map(|(c,b)|(*c,pcs::ExtraTab::Packed(b.clone()))).collect()).unwrap();
    let vk=mprove::preprocess::preprocess(&program).unwrap().vk;
    let mut tp=prefix(&vk,&prepared.cm_g,&input,&output,&layout,&lens);
    let (vsp,_)=vs::prove_vs(&sys,&input,&mut tp).unwrap();
    let mut tv=prefix(&vk,&prepared.cm_g,&input,&output,&layout,&lens);
    let vsc=vs::verify_vs(sys.a_rom,sys.log_t,&input,&vsp,&mut tv).unwrap();
    let (memory,section,initial)=mem4::prove(&mut tp,&regs,&params,None,codes.clone(),&layout,&sys.w_rows).unwrap();
    assert!(initial.is_empty());
    let memory_bytes=mem4::to_bytes(&section);
    let mut section=mem4::from_bytes(&memory_bytes).unwrap();
    assert_eq!(section.addresses.len(),3);
    let before_memory=|| {
        let mut ts=prefix(&vk,&prepared.cm_g,&input,&output,&layout,&lens);
        vs::verify_vs(sys.a_rom,sys.log_t,&input,&vsp,&mut ts).unwrap(); ts
    };
    let (mc,initial)=mem4::verify(&mut tv,&params,&codes,&section,&layout,false).unwrap();
    assert!(initial.is_empty());
    eq_claims(&claims(&memory.claims),&claims(&mc));
    // Missing a prior-address consumer must fail even before PCS.
    for omitted in 0..3 {
        let removed=section.addresses.remove(omitted);
        assert!(mem4::verify(&mut before_memory(),&params,&codes,&section,&layout,false).is_err());
        section.addresses.insert(omitted,removed);
    }
    for i in 0..section.twist.prior.len() {
        section.twist.prior[i]=section.twist.prior[i]+F::ONE;
        assert!(mem4::verify(&mut before_memory(),&params,&codes,&section,&layout,false).is_err());
        section.twist.prior[i]=section.twist.prior[i]+F::ONE;
    }
    let first=layout.col_base(SegId::Alu) as usize+marith::visa::alu_bits::EC_A1 as usize;
    let a1:Vec<_>=(0..1<<n).map(|j|(0..64).fold(0u64,|a,b|a|((sys.w_rows.bit_padded(j,first+b) as u64)<<b))).collect();
    assert!(a1.iter().any(|x|x>>63==1));
    let (ap,ac)=ecall_a1::prove(&mut tp,&layout,&a1,&regs).unwrap();
    let ap=ecall_a1::A1Proof::from_bytes(&ap.to_bytes(),&layout).unwrap();
    let av=ecall_a1::verify(&mut tv,&layout,&ap).unwrap();
    eq_claims(&claims(&ac),&claims(&av));
    let (tape_proof,tc)=tape::prove_tape(&tt,SegId::Tape.code(),tape_alloc,&Arc::new(tb),&mut tp).unwrap();
    let tape_proof=tape::tape_stage_from_bytes(&tape::tape_stage_to_bytes(&tape_proof)).unwrap();
    let tcv=tape::verify_tape(sys.log_t,tt.log_l2,output.len(),SegId::Tape.code(),tape_alloc,&output,&tape_proof,&mut tv).unwrap();
    eq_claims(&tc,&tcv);
    let scan_out=tw::twist_stage_prove(&mut tp,&scan,&sp,&[],scodes.clone());
    let sc=tw::twist_stage_verify(&mut tv,&sp,&scodes,&scan_out.proof).unwrap();
    eq_claims(&claims(&scan_out.claims),&claims(&sc));
    let groups=[claims(&mc),claims(&av),tcv,claims(&sc)];
    let stage:Vec<_>=groups.iter().flatten().cloned().collect();
    let mut certificate=String::from("group\tordinal\tcode\tvariables\tpoint_F256_LE\tvalue_F256_LE\tsource_F256_LE\n");
    for (i,c) in stage.iter().enumerate() {assert_eq!(c.2,source(c,&layout,&sys.w_rows,&extras),"source claim {i} code {}",c.0);}
    for (name,group) in ["MEM4","A1","Tape","Scan"].iter().zip(&groups) {
        for (i,c) in group.iter().enumerate() {
            let bytes:Vec<_>=c.1.iter().flat_map(|x|x.canonical_bytes()).collect();
            certificate+=&format!("{name}\t{i}\t{}\t{}\t{}\t{}\t{}\n",c.0,c.1.len(),hex(&bytes),
                hex(&c.2.canonical_bytes()),hex(&source(c,&layout,&sys.w_rows,&extras).canonical_bytes()));
        }
    }
    assert_eq!(vsc.len(),layout.seg_subcubes().len());
    for (i,(c,cube)) in vsc.iter().zip(layout.seg_subcubes()).enumerate() {
        assert_eq!(c.poly,mpoly::PolyId::Segment(cube.id.unwrap().code()));
        let point=c.point[n..].iter().chain(&c.point[..n]).copied().collect();
        let source_claim=(ecall_a1::EXACT_COMPONENT|i as u32,point,c.value);
        let actual=source(&source_claim,&layout,&sys.w_rows,&extras);
        assert_eq!(actual,c.value,"VS source subcube {i}");
        let bytes:Vec<_>=c.point.iter().flat_map(|x|x.canonical_bytes()).collect();
        certificate+=&format!("VS:{:?}:{:?}\t{i}\t{}\t{}\t{}\t{}\t{}\n",cube.id.unwrap(),
            vs::consumer_for_seg(&cube.id.unwrap()),cube.id.unwrap().code(),c.point.len(),hex(&bytes),
            hex(&c.value.canonical_bytes()),hex(&actual.canonical_bytes()));
    }
    let rom=tape::rom_bit_table(&mvm::rom::Rom::build(&exp));
    let ram=mprove::preprocess::ram0_bit_table(&mprove::preprocess::ram0_word_list(&program).unwrap());
    let rn=rom.len().trailing_zeros()-7;
    let an=ram.len().trailing_zeros()-7;
    let public_claim=|bits:&[u8]| {let point:Vec<_>=(0..bits.len().trailing_zeros()).map(|i|F{lo:K(71+i as u128),hi:K(103+i as u128)}).collect();
        let table:Vec<_>=bits.iter().map(|&b|F::from_k(K(b as u128))).collect();
        let value=mpoly::fold_table256(&table,&point);vec![(point,value)]};
    let rc=public_claim(&rom); let ic=public_claim(&ram);
    let root=prepared.cm_g;
    let replay=|| {
        let mut ts=prefix(&vk,&root,&input,&output,&layout,&lens);
        vs::verify_vs(sys.a_rom,sys.log_t,&input,&vsp,&mut ts).unwrap();
        mem4::verify(&mut ts,&params,&codes,&section,&layout,false).unwrap();
        ecall_a1::verify(&mut ts,&layout,&ap).unwrap();
        tape::verify_tape(sys.log_t,tt.log_l2,output.len(),SegId::Tape.code(),tape_alloc,&output,&tape_proof,&mut ts).unwrap();
        tw::twist_stage_verify(&mut ts,&sp,&scodes,&scan_out.proof).unwrap(); ts
    };
    let proof=pcs::total::open(prepared,&vsc,&stage,
        pcs::total::ProgramTable{bits:&rom,claims:&rc,params_log_len:rn,root:vk.cm_rom},
        pcs::total::ProgramTable{bits:&ram,claims:&ic,params_log_len:an,root:vk.cm_ram0},&mut tp).unwrap();
    let encoded=pcs::total::to_bytes(&proof,sys.a_rom,sys.log_t,&lens,rn,an).unwrap();
    let proof=pcs::total::from_bytes(&encoded,sys.a_rom,sys.log_t,&lens,rn,an).unwrap();
    let verify=|stage:&[Claim],ts:&mut Transcript|pcs::total::verify(sys.a_rom,sys.log_t,&lens,&vsc,stage,
        pcs::total::ProgramClaims{claims:&rc,params_log_len:rn,root:vk.cm_rom},
        pcs::total::ProgramClaims{claims:&ic,params_log_len:an,root:vk.cm_ram0},&proof,ts);
    verify(&stage,&mut replay()).unwrap();
    for i in 0..stage.len() {
        for delta in [F::ONE,F{lo:K::ZERO,hi:K(1<<127)}] {
            let mut changed=stage.clone(); changed[i].2=changed[i].2+delta;
            assert!(verify(&changed,&mut replay()).is_err(),"changed residual {i}");
        }
        let mut omitted=stage.clone(); omitted.remove(i);
        assert!(verify(&omitted,&mut replay()).is_err(),"omitted residual {i}");
    }
    for i in 0..vsc.len() {
        let mut changed=vsc.clone(); changed[i].value=changed[i].value+F::ONE;
        assert!(pcs::total::verify(sys.a_rom,sys.log_t,&lens,&changed,&stage,
            pcs::total::ProgramClaims{claims:&rc,params_log_len:rn,root:vk.cm_rom},
            pcs::total::ProgramClaims{claims:&ic,params_log_len:an,root:vk.cm_ram0},&proof,&mut replay()).is_err());
        let mut omitted=vsc.clone();omitted.remove(i);
        assert!(pcs::total::verify(sys.a_rom,sys.log_t,&lens,&omitted,&stage,
            pcs::total::ProgramClaims{claims:&rc,params_log_len:rn,root:vk.cm_rom},
            pcs::total::ProgramClaims{claims:&ic,params_log_len:an,root:vk.cm_ram0},&proof,&mut replay()).is_err());
    }
    if let Some(path)=std::env::var_os("ECALL_COMPOSITION_OUT") {
        let out=std::path::PathBuf::from(path);std::fs::create_dir_all(&out).unwrap();
        for (name,data) in [("VS.bin",vs::vs_proof_to_bytes(&vsp)),("MEM4.bin",memory_bytes.clone()),
            ("A1.bin",ap.to_bytes()),("Tape.bin",tape::tape_stage_to_bytes(&tape_proof)),
            ("Scan.bin",tw::twist_stage_to_bytes(&scan_out.proof)),("Mosaic.bin",encoded.clone()),
            ("key.bin",vk.to_bytes()),("input.bin",input.to_vec()),("output.bin",output.clone())] {
            std::fs::write(out.join(name),data).unwrap();
        }
        std::fs::write(out.join("coverage.tsv"),certificate).unwrap();
        let (spans,codewords)=super::accounting::describe(&proof,&encoded,sys.a_rom,sys.log_t,&lens,rn,an);
        std::fs::write(out.join("mosaic-spans.tsv"),spans).unwrap();
        std::fs::write(out.join("codewords.tsv"),codewords).unwrap();
    }
    eprintln!("COMPOSED rows={} output_B={} VS_claims={} MEM4_claims={} A1_claims={} Tape_claims={} Scan_claims={} MEM4_B={} A1_B={} Tape_B={} Scan_B={} totalPCS_B={}",
        1usize<<n,output.len(),vsc.len(),groups[0].len(),groups[1].len(),groups[2].len(),groups[3].len(),
        memory_bytes.len(),ap.to_bytes().len(),tape::tape_stage_to_bytes(&tape_proof).len(),
        tw::twist_stage_to_bytes(&scan_out.proof).len(),encoded.len());
    println!("ECALL_MEM4_A1_TAPE_SCAN_COMMON_PCS_COMPLETE_MUTATION_OMISSION_PASS");
}
