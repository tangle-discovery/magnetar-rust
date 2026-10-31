//! Hostile records in an active prefix with a real padding reset.
use mprove::{c3, protocol3};
use mvm::{elf, micro, virt};
fn main() {
    let root = std::path::PathBuf::from(std::env::args().nth(1).expect("repository"));
    let prog = elf::load(&std::fs::read(root.join("guests/fibonacci.elf")).unwrap()).unwrap();
    let exp = virt::expand(&prog).unwrap();
    let input = [0u8;32];
    let (mut records, end) = micro::run_native_budget_from(&prog,&exp,input,107,exp.entry_micro_pc).unwrap();
    assert!(matches!(end,micro::MicroEnd::NotHalted{..}));
    let output = match end { micro::MicroEnd::NotHalted{output,..} => output, _ => unreachable!() };
    let count=records.len() as u32;
    records.resize(128,micro::halted_record(exp.halt_micro_pc(),107));
    let honest=c3::prove_c3_with_budget_records(&prog,&exp,records.clone(),output.clone(),&input,exp.entry_micro_pc,107,count,false).unwrap();
    let vk=mprove::preprocess::preprocess(&prog).unwrap().vk;
    c3::verify_c3_for_cycles(&vk,&input,&output,&c3::c3_to_bytes(&honest),107).unwrap();
    let mut bad=records.clone();bad[40].retired^=1<<8;
    let good=protocol3::build_vs_with_records(&prog,&records,&input).unwrap();
    let forged=protocol3::build_vs_with_records(&prog,&bad,&input).unwrap();
    let layout=marith::layout::Layout::new(good.a_rom,30,good.log_t);
    let base=layout.col_base(marith::layout::SegId::IncState) as usize;
    for row in 0..128 { for bit in 0..good.a_rom as usize+33 {
        assert_eq!(good.w_rows.bit_padded(row,base+bit),forged.w_rows.bit_padded(row,base+bit));
    }}
    let err=match c3::prove_c3_with_budget_records(&prog,&exp,bad,output,&input,exp.entry_micro_pc,107,count,false) {
        Ok(_)=>panic!("XOR-preserving active counter splice produced a proof"), Err(e)=>e };
    assert!(err.contains("state continuity"),"{err}");
    println!("ACTIVE_PREFIX_XOR_SPLICE_REJECTED {err}");

    // A prefix cut inside a virtual expansion can have a numerically valid
    // retired counter. It must still fail the authenticated terminal-retire
    // claim, rather than masquerading as a complete native-instruction cut.
    use elf::testutil::{build_test_elf,enc};
    let words=[enc::i_type(1,0,0,10,enc::OP_IMM),enc::r_type(0,10,10,1,10,enc::OP),
        enc::i_type(0,0,0,10,enc::OP_IMM),enc::i_type(93,0,0,17,enc::OP_IMM),enc::ECALL];
    let image:Vec<u8>=words.iter().flat_map(|w|w.to_le_bytes()).collect();
    let prog=elf::load(&build_test_elf(0x1000,&[(0x1000,elf::PF_R|elf::PF_X,image)])).unwrap();
    let exp=virt::expand(&prog).unwrap();
    let (mut records,_)=micro::run_native_budget_from(&prog,&exp,input,2,exp.entry_micro_pc).unwrap();
    assert!(records.last().unwrap().row.retire);records.pop();
    assert!(!records.last().unwrap().row.retire,"fixture needs a multi-row instruction");
    assert_eq!(records.last().unwrap().retired,1);
    let count=records.len() as u32;
    let t=records.len().next_power_of_two().max(8);
    records.resize(t,micro::halted_record(exp.halt_micro_pc(),1));
    match c3::prove_c3_with_budget_records(&prog,&exp,records,vec![],&input,exp.entry_micro_pc,1,count,false) {
        Err(e)=>println!("PARTIAL_NATIVE_INSTRUCTION_REJECTED {e}"),
        Ok(p)=>{
            let vk=mprove::preprocess::preprocess(&prog).unwrap().vk;
            assert!(c3::verify_c3_for_cycles(&vk,&input,&[],&c3::c3_to_bytes(&p),1).is_err());
            println!("PARTIAL_NATIVE_INSTRUCTION_REJECTED by verifier");
        }
    }
    println!("STRICT_ACTIVE_PREFIX_HOSTILE_PASS");
}
