//! Standalone read-only workload/arith geometry auditor; compile with the
//! inherited release rlibs. No shared instrumentation edits or proving changes.
use std::collections::BTreeSet;
use marith::layout::{Layout, SegId};
use mspartan::r1cs::R1cs;

fn relation(r: &R1cs) -> String {
    let mut rows = BTreeSet::new();
    for mat in [&r.a, &r.b, &r.c] { for &(i, _, _) in &mat.entries {rows.insert(i);} }
    format!("{{\"m\":{},\"nonempty_rows\":{},\"nnz_a\":{},\"nnz_b\":{},\"nnz_c\":{}}}",r.m(),rows.len(),r.a.entries.len(),r.b.entries.len(),r.c.entries.len())
}

fn main() {
    let args:Vec<_> = std::env::args().collect();
    let bytes=std::fs::read(&args[1]).unwrap();
    let prog=mvm::elf::load(&bytes).unwrap();
    let exp=mvm::virt::expand(&prog).unwrap();
    let mut seed=[0u8;32];
    for (i,b) in seed.iter_mut().enumerate(){*b=u8::from_str_radix(&args[2][i*2..i*2+2],16).unwrap();}
    let budget:u64=args[3].parse().unwrap();
    let (records,out)=mprove::protocol3::run_guest_with_end(&prog,&exp,seed,budget).unwrap();
    let first=records.iter().position(|r|r.halted).unwrap();
    let retired=records[first].retired;
    let t=records.len();let lt=t.trailing_zeros();
    let layout=Layout::new(exp.a_rom,30,lt);
    let (dual,seg,w)=mprove::protocol3::build_dual_relation(exp.a_rom,lt).unwrap();
    let mut segments=Vec::new();
    for s in &layout.segs {
        let direct=matches!(s.id,SegId::Alu|SegId::Flags|SegId::StoreCopy|SegId::LowBits|SegId::Tape|SegId::IncState);
        segments.push(format!("{{\"name\":\"{}\",\"base\":{},\"exact_width\":{},\"alloc\":{},\"owned_width\":{},\"direct\":{}}}",s.id.name(),s.base,s.width,s.alloc,layout.seg_end(s.id)-s.base,direct));
    }
    let owned:u64=layout.seg_subcubes().iter().map(|s|1u64<<s.log_len).sum();
    let exact:u64=layout.segs.iter().map(|s|s.width as u64).sum();
    println!("{{\"requested_cycles\":{budget},\"retired\":{retired},\"virtual_rows_before_halt\":{first},\"virtual_rows_including_first_halt\":{},\"padded_T\":{t},\"log2_t\":{lt},\"a_rom\":{},\"expanded_static_rows\":{},\"output_bytes\":{},\"step_record_size\":{},\"step_record_len\":{},\"step_record_capacity\":{},\"w_vars\":{w},\"exact_columns\":{exact},\"owned_columns\":{owned},\"w_packed_bytes\":{},\"obsolete_w_u8_bytes\":{},\"hypothetical_w_f128_bytes\":{},\"hypothetical_w_f256_bytes\":{},\"simd_instances\":{t},\"bin\":{},\"fld\":{},\"segment_subcubes\":{},\"all_subcubes\":{},\"segments\":[{}]}}",
        first+1,exp.a_rom,exp.row_count,out.len(),std::mem::size_of::<mvm::micro::StepRecord>(),records.len(),records.capacity(),
        16u64*t as u64*(w as u64).div_ceil(128),t as u64*w as u64,t as u64*w as u64*16,t as u64*w as u64*32,
        relation(&dual.bin.base),relation(&dual.fld.base),layout.seg_subcubes().len(),seg.segments.len(),segments.join(","));
}
