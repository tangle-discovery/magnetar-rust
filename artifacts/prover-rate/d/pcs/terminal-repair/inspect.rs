//! Dissect both repaired-terminal C3 codecs; compare models with actual bytes.
use mfield::tower256::F256;
use mpcs::{evalarg::total::{Statement, byte_breakdown, terminal_params, terminal_byte_breakdown, TerminalByteBreakdown}, params};
use mprove::{c3, pcs, wire::Vk};

fn terminal(arm: &str, label: usize, p: &mpcs::commit::LigeritoParams, proof: &mpcs::evalarg::LigeritoProof) -> usize {
    let b: TerminalByteBreakdown = terminal_byte_breakdown(p).unwrap();
    let dims=p.dims.iter().map(|(m,n)|format!("[{m},{n}]")).collect::<Vec<_>>().join(",");
    println!("PARAMS {{\"arm\":\"{}\",\"oracle\":{},\"dims\":[{}],\"queries\":{},\"log_inv_rate\":{}}}",arm,label,dims,p.queries,p.log_inv_rate);
    let actual = proof.to_bytes(p).len();
    assert_eq!(actual, b.total);
    assert_eq!(b.oracle_elements, proof.terminal.len());
    assert_eq!(b.rows, proof.rows.iter().flatten().map(|r| r.len()*16).sum::<usize>());
    assert_eq!(b.paths, proof.paths.iter().flatten().map(|r| r.len()*32).sum::<usize>());
    println!("LIGERITO {{\"arm\":\"{}\",\"oracle\":{},\"roots\":{},\"rows\":{},\"paths\":{},\"rounds\":{},\"bottom_elements\":{},\"bottom_values\":{},\"bottom_length_prefix\":{},\"w\":{},\"total\":{}}}",arm,label,b.roots,b.rows,b.paths,b.rounds,b.oracle_elements,b.oracle_values,b.oracle_length,b.final_value,b.total);
    actual
}
fn main() {
    let a: Vec<_> = std::env::args().collect(); assert_eq!(a.len(),4,"inspect VK BEFORE AFTER");
    let vk=Vk::from_bytes(&std::fs::read(&a[1]).unwrap()).unwrap();
    let mut counts=Vec::new(); let mut sizes=Vec::new();
    for (arm,path) in a[2..].iter().enumerate() {
        let bytes=std::fs::read(path).unwrap(); let p=c3::c3_from_bytes(&bytes).unwrap();
        let extra=c3::stage_extra_lens(p.log2_t,p.log_l2,vk.log_rows_rom);
        let (_,_,l)=pcs::mosaic_layout_for(vk.log_rows_rom,p.log2_t,&extra).unwrap();
        let rom_log=(vk.log_rows_rom+vk.cols_rom.next_power_of_two().trailing_zeros()).max(13);
        let rn=rom_log-7; let an=vk.log_words_ram-1;
        let ps=[params::params_for_log_len((l-7)as u32),params::params_for_log_len_lagrange(rn),params::params_for_log_len_lagrange(an)];
        let ss:Vec<_>=ps.iter().enumerate().map(|(i,params)|Statement{label:i as u32,params:params.clone(),root:[0;32],point:vec![F256::ZERO;(params.dims[0].0+params.dims[0].1)as usize],value:F256::ZERO}).collect();
        let m=&p.mosaic_section;
        let evaluation; let prefix; let arguments;
        if arm==0 {
            let wl=pcs::pcs_wire_len(m,l,rom_log as usize+6).unwrap();
            let w=pcs::pcs_proof_from_bytes(&m[..wl],p.log2_t,vk.log_rows_rom,&extra).unwrap();
            let rl=u32::from_le_bytes(m[wl..wl+4].try_into().unwrap())as usize;
            let r=pcs::bit_table_opening_from_bytes(&m[wl+4..wl+4+rl],rn,rom_log as usize).unwrap();
            let ram=pcs::bit_table_opening_from_bytes(&m[wl+4+rl..],an,(an+7)as usize).unwrap();
            let wb=pcs::pcs_proof_to_bytes(&w,p.log2_t,vk.log_rows_rom,&extra);
            let rb=pcs::bit_table_opening_to_bytes(&r,rn); let ab=pcs::bit_table_opening_to_bytes(&ram,an);
            assert_eq!(&m[..wl],wb); assert_eq!(&m[wl+4..wl+4+rl],rb); assert_eq!(&m[wl+4+rl..],ab);
            evaluation=terminal("before",0,&ps[0],&w.lig)+terminal("before",1,&ps[1],&r.lig)+terminal("before",2,&ps[2],&ram.lig);
            let bs=[&w.batch,&r.batch,&ram.batch]; let rs=[&w.rs,&r.rs,&ram.rs];
            let points=bs.iter().map(|b|b.r_G.len()*32).sum::<usize>();
            let rounds=bs.iter().map(|b|b.round_msgs.len()*96).sum::<usize>();
            let ring=rs.iter().map(|p|p.to_bytes().len()).sum::<usize>();
            // cm_G + three batch scalars + 3*(round count, RS length, Ligerito length) + ROM split length.
            let framing=32+3*32+3*12+4;
            prefix=framing+points+rounds+ring; arguments=3;
            assert_eq!(m.len(),prefix+evaluation);
            println!("REDUCTION {{\"arm\":\"before\",\"framing_and_scalars\":{},\"points\":{},\"rounds\":{},\"ring\":{},\"ligerito_length_prefixes\":12,\"total\":{}}}",framing,points,rounds,ring,prefix);
        } else {
            let t=pcs::total::from_bytes(m,vk.log_rows_rom,p.log2_t,&extra,rn,an).unwrap();
            assert_eq!(*m,pcs::total::to_bytes(&t,vk.log_rows_rom,p.log2_t,&extra,rn,an).unwrap());
            let b=byte_breakdown(&ss).unwrap(); let tp=terminal_params(&ss).unwrap();
            assert_eq!(b.total,t.evaluation.to_bytes(&ss).unwrap().len());
            assert_eq!(b.terminal,terminal("after",0,&tp,&t.evaluation.terminal));
            for (s,opening) in b.sources.iter().zip(&t.evaluation.top) {
                assert_eq!(s.rows,opening.rows.iter().map(|r|r.len()*16).sum::<usize>());
                assert_eq!(s.paths,opening.paths.iter().map(|p|p.len()*32).sum::<usize>());
                println!("SOURCE {{\"label\":{},\"queries\":{},\"row_elements\":{},\"path_nodes\":{},\"rows\":{},\"paths\":{}}}",s.label,s.queries,s.row_elements,s.path_nodes,s.rows,s.paths);
            }
            let bs=[&t.witness.batch,&t.rom.batch,&t.ram0.batch]; let rs=[&t.witness.rs,&t.rom.rs,&t.ram0.rs];
            let points=bs.iter().map(|b|b.r_G.len()*32).sum::<usize>();
            let rounds=bs.iter().map(|b|b.round_msgs.len()*96).sum::<usize>();
            let ring=rs.iter().map(|p|p.to_bytes().len()).sum::<usize>();
            let framing=32+8+3*32; prefix=framing+points+rounds+ring; evaluation=b.total; arguments=1;
            assert_eq!(m.len(),prefix+evaluation);
            println!("REDUCTION {{\"arm\":\"after\",\"framing_and_scalars\":{},\"points\":{},\"rounds\":{},\"ring\":{},\"ligerito_length_prefixes\":0,\"total\":{}}}",framing,points,rounds,ring,prefix);
            println!("JOINT_BYTES {{\"framing\":{},\"source_rows\":{},\"source_paths\":{},\"joint_rounds\":{},\"joint_value\":{},\"terminal\":{},\"terminal_bottom_elements\":{},\"terminal_bottom_bytes\":{},\"terminal_bottom_length_prefix\":{},\"total\":{}}}",b.framing,b.source_rows,b.source_paths,b.joint_rounds,b.joint_value,b.terminal,b.terminal_detail.oracle_elements,b.terminal_detail.oracle_values,b.terminal_detail.oracle_length,b.total);
            println!("JOINT_GEOMETRY originals={:?} terminal={:?}",ps,tp);
            println!("CONDITIONAL_PARTIAL_LEVELS {}",pcs::total::check_query_budget(vk.log_rows_rom,p.log2_t,&extra,rn,an).unwrap());
        }
        println!("PROOF_BYTES {{\"arm\":{},\"proof\":{},\"mosaic\":{},\"prefix\":{},\"evaluation\":{},\"terminal_arguments\":{},\"log_t\":{},\"retired\":{},\"requested\":{}}}",arm,bytes.len(),m.len(),prefix,evaluation,arguments,p.log2_t,p.retired,p.requested_cycles);
        let mut pos=16; let mut sections=Vec::new();
        while pos<bytes.len(){let n=u32::from_le_bytes(bytes[pos..pos+4].try_into().unwrap())as usize;pos+=4;sections.push(n);pos+=n;}
        assert_eq!(pos,bytes.len());assert_eq!(sections.iter().sum::<usize>()+16+4*sections.len(),bytes.len());
        counts.push(sections);sizes.push(bytes.len());
    }
    assert_eq!(counts[0].len(),counts[1].len()); assert_eq!(&counts[0][..10],&counts[1][..10]);
    assert_eq!(sizes[1] as isize-sizes[0] as isize,counts[1][10] as isize-counts[0][10] as isize);
    println!("SECTION_BYTES before={:?} after={:?}",counts[0],counts[1]);
    println!("BYTE_ACCOUNTING_PASS");
}
