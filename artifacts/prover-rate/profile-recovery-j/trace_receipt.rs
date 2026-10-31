// Separate post-timing geometry check. Never linked into the timed binary.
use std::{env,fs};
use mvm::micro::{StepRecord,MicroEnd};
fn canonical_padding(r:&StepRecord, halt:u32, retired:u32)->bool {
    let c=mvm::micro::halted_record(halt,retired);
    r.micro_pc==c.micro_pc && r.row==c.row && r.rs1_idx==0 && r.rs2_idx==0 && r.rd_idx==0
    && r.rs1v==0 && r.rs2v==0 && r.rdv==0 && r.ram_r==0 && r.ram_wa==0 && r.ram_wv==0
    && r.eff_pc==0 && r.shift_out==0 && !r.taken && r.halted && r.ecall_kind==0
    && !r.store_en && r.store_copy==(0,0) && r.lowbits==0 && r.tape_val==0
    && r.tape_len==0 && r.retired==retired
}
fn main(){
    let a:Vec<String>=env::args().collect(); assert_eq!(a.len(),4);
    let program=fs::read(&a[1]).unwrap(); let input=fs::read(&a[2]).unwrap();
    let seed:[u8;32]=input.try_into().unwrap(); let proof=fs::read(&a[3]).unwrap();
    assert_eq!(&proof[0..4],b"MAGP");
    let version=u32::from_le_bytes(proof[4..8].try_into().unwrap()); assert_eq!(version,1);
    let log_t=u32::from_le_bytes(proof[8..12].try_into().unwrap()); assert_eq!(log_t,20);
    let header_retired=u32::from_le_bytes(proof[12..16].try_into().unwrap());
    let elf=mvm::elf::load(&program).unwrap(); let exp=mvm::virt::expand(&elf).unwrap();
    let mut records=0usize; let mut active=0usize; let mut halted=0usize;
    let mut first_halt=None; let mut padding_valid=true; let mut retire_flags=0u32;
    let mut retired_last=0u32; let mut retired_monotone=true; let mut classes=[0usize;16];
    let end=mvm::micro::run_micro_with(&elf,&exp,seed,1<<20,&mut |r|{
        records+=1; classes[r.row.class as usize]+=1;
        if r.halted { if first_halt.is_none(){first_halt=Some(records-1);}
            halted+=1; padding_valid &= canonical_padding(r,exp.halt_micro_pc(),header_retired);
        }else{ active+=1; assert!(first_halt.is_none()); }
        retire_flags+=r.row.retire as u32;
        retired_monotone &= r.retired==retired_last+(r.row.retire as u32);
        retired_last=r.retired;
    }).unwrap();
    let (cycles,retired,output)=match end{MicroEnd::Halted{cycles,retired,output}=>(cycles,retired,output),_=>panic!("not halted")};
    assert_eq!(cycles,1<<20); assert_eq!(records,1<<20); assert_eq!(active+halted,records);
    assert_eq!(first_halt,Some(active)); assert!(active>records/2);
    assert_eq!((active+1).next_power_of_two(),records);
    assert!(padding_valid && retired_monotone); assert_eq!(retired,header_retired);
    assert_eq!(retire_flags,retired); assert_eq!(retired_last,retired);
    let output_hex:String=output.iter().map(|b|format!("{b:02x}")).collect();
    let layout=marith::layout::Layout::new(exp.a_rom,30,log_t);
    let cols=marith::cols::Cols::new(layout.clone());
    let zc=marith::r1cs::ZCols::new(exp.a_rom,layout.total_cols());
    let s1=marith::s1::build_s1(&cols,&marith::visa::MachineConfig::FULL,&zc);
    let s2=marith::s2::build_s2(&cols,&marith::visa::MachineConfig::FULL,&zc);
    let nnz1:usize=s1.mats.rows.iter().map(|r|r.a.len()+r.b.len()+r.c.len()).sum();
    let nnz2:usize=s2.mats.rows.iter().map(|r|r.a.len()+r.b.len()+r.c.len()).sum();
    let (dual,_,w_vars)=mprove::protocol3::build_dual_relation(exp.a_rom,log_t).unwrap();
    let log_l2=(output.len().max(1)).next_power_of_two().trailing_zeros();
    let extras=mprove::c3::stage_extra_lens(log_t,log_l2,exp.a_rom);
    let (ml,_,l)=mprove::pcs::mosaic_layout_for(exp.a_rom,log_t,&extras).unwrap();
    println!("{{\"status\":\"TRACE_GEOMETRY_PASS\",\"records\":{records},\"log_t\":{log_t},\"active_micro_rows\":{active},\"halted_rows\":{halted},\"retired_rv64i\":{retired},\"retire_flags\":{retire_flags},\"first_halted_index\":{},\"canonical_halted_padding\":{padding_valid},\"retired_monotone\":{retired_monotone},\"proof_header_matches\":true,\"output_hex\":\"{output_hex}\",\"a_rom\":{},\"rom_rows_unpadded\":{},\"rom_rows_padded\":{},\"step_record_bytes\":{},\"w_vars\":{w_vars},\"s1_rows\":{},\"s1_nnz\":{nnz1},\"s2_rows\":{},\"s2_nnz\":{nnz2},\"bin_m\":{},\"fld_m\":{},\"log_l2\":{log_l2},\"mosaic_log_bits\":{l},\"mosaic_components\":{},\"aux_components\":{},\"row_class_counts\":{:?},\"scope\":\"post-timing independent execution of unchanged native micro engine; no soundness verdict\"}}",first_halt.unwrap(),exp.a_rom,exp.row_count,1u64<<exp.a_rom,std::mem::size_of::<StepRecord>(),s1.mats.rows.len(),s2.mats.rows.len(),dual.bin.base.m(),dual.fld.base.m(),ml.n_components(),extras.len(),classes);
}
