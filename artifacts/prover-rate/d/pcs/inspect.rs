//! Inspect real C3 proof bytes using the actual standalone and joint codecs.
use mfield::tower256::F256;
use mpcs::{evalarg::total::{Statement,byte_breakdown,terminal_params},params};
use mprove::{c3,pcs,wire::Vk};
fn main() {
    let a: Vec<_> = std::env::args().collect();
    assert_eq!(a.len(),4,"inspect VK BEFORE AFTER");
    let vk=Vk::from_bytes(&std::fs::read(&a[1]).unwrap()).unwrap();
    let mut counts=Vec::new();
    for (i,path) in a[2..].iter().enumerate() {
        let bytes=std::fs::read(path).unwrap();
        let p=c3::c3_from_bytes(&bytes).unwrap();
        let extra=c3::stage_extra_lens(p.log2_t,p.log_l2,vk.log_rows_rom);
        let (_,_,l)=pcs::mosaic_layout_for(vk.log_rows_rom,p.log2_t,&extra).unwrap();
        let rom_log=(vk.log_rows_rom+vk.cols_rom.next_power_of_two().trailing_zeros()).max(13);
        let rn=rom_log-7; let an=vk.log_words_ram-1;
        let ps=[params::params_for_log_len((l-7)as u32),params::params_for_log_len_lagrange(rn),params::params_for_log_len_lagrange(an)];
        let ss:Vec<_>=ps.iter().enumerate().map(|(i,params)|Statement{label:i as u32,params:params.clone(),root:[0;32],point:vec![F256::ZERO;(params.dims[0].0+params.dims[0].1)as usize],value:F256::ZERO}).collect();
        let m=&p.mosaic_section;
        let terminal_bytes; let reduction_bytes; let arguments;
        if i==0 {
            let wl=pcs::pcs_wire_len(m,l,rom_log as usize+6).unwrap();
            let w=pcs::pcs_proof_from_bytes(&m[..wl],p.log2_t,vk.log_rows_rom,&extra).unwrap();
            let rl=u32::from_le_bytes(m[wl..wl+4].try_into().unwrap())as usize;
            let r=pcs::bit_table_opening_from_bytes(&m[wl+4..wl+4+rl],rn,rom_log as usize).unwrap();
            let ram=pcs::bit_table_opening_from_bytes(&m[wl+4+rl..],an,(an+7)as usize).unwrap();
            terminal_bytes=w.lig.to_bytes(&ps[0]).len()+r.lig.to_bytes(&ps[1]).len()+ram.lig.to_bytes(&ps[2]).len();
            reduction_bytes=m.len()-terminal_bytes; arguments=3;
        } else {
            let t=pcs::total::from_bytes(m,vk.log_rows_rom,p.log2_t,&extra,rn,an).unwrap();
            let b=byte_breakdown(&ss).unwrap(); let tp=terminal_params(&ss).unwrap();
            assert_eq!(b.total,t.evaluation.to_bytes(&ss).unwrap().len());
            assert_eq!(b.terminal,t.evaluation.terminal.to_bytes(&tp).len());
            terminal_bytes=b.terminal; reduction_bytes=m.len()-b.total; arguments=1;
            let partial=pcs::total::check_query_budget(vk.log_rows_rom,p.log2_t,&extra,rn,an).unwrap();
            println!("JOINT_BYTES {{\"framing\":{},\"source_rows\":{},\"source_paths\":{},\"joint_rounds\":{},\"joint_value\":{},\"terminal\":{},\"total\":{},\"reduction_prefix\":{},\"partial_levels\":{}}}",b.framing,b.source_rows,b.source_paths,b.joint_rounds,b.joint_value,b.terminal,b.total,reduction_bytes,partial);
            println!("JOINT_GEOMETRY originals={:?} terminal={:?}",ps,tp);
        }
        println!("PROOF_BYTES {{\"arm\":{},\"proof\":{},\"mosaic\":{},\"reduction_prefix\":{},\"terminal_arguments\":{},\"terminal_bytes\":{},\"log_t\":{},\"retired\":{},\"requested\":{}}}",i,bytes.len(),m.len(),reduction_bytes,arguments,terminal_bytes,p.log2_t,p.retired,p.requested_cycles);
        let mut pos=16; let mut sections=Vec::new();
        while pos<bytes.len(){let n=u32::from_le_bytes(bytes[pos..pos+4].try_into().unwrap())as usize;pos+=4;sections.push(n);pos+=n;}
        assert_eq!(pos,bytes.len());assert_eq!(sections.iter().sum::<usize>()+16+4*sections.len(),bytes.len());
        counts.push(sections);
    }
    assert_eq!(counts[0].len(),counts[1].len());
    println!("SECTION_BYTES before={:?} after={:?}",counts[0],counts[1]);
    println!("BYTE_ACCOUNTING_PASS");
}
