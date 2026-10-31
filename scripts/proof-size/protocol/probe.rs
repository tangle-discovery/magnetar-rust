//! Independent codec roundtrips and source-bound geometry; no shared-code changes.
use std::{env,fs};
use mprove::{c3,pcs,memwire,memwire_stages as mw,memstages as ms,protocol3 as vs,wire};
fn main() {
    let a:Vec<String>=env::args().collect();
    let wire_bytes=fs::read(&a[1]).unwrap();
    let vk=wire::Vk::from_bytes(&fs::read(&a[2]).unwrap()).unwrap();
    let pj=wire::PublicJson::from_json(&fs::read_to_string(&a[3]).unwrap()).unwrap();
    let input=mprove::audit::decode_hex64(&pj.input_hex).unwrap();
    let output=mprove::audit::decode_hex(&pj.output_hex).unwrap();
    let p=c3::c3_from_bytes(&wire_bytes).unwrap();
    assert_eq!(c3::c3_to_bytes(&p),wire_bytes);
    assert_eq!(vs::vs_proof_to_bytes(&vs::vs_proof_from_bytes(&p.vs_section).unwrap()),p.vs_section);
    for b in [&p.regs_section,&p.ram_section,&p.scan_section] { assert_eq!(memwire::twist_stage_to_bytes(&memwire::twist_stage_from_bytes(b).unwrap()),*b); }
    assert_eq!(ms::tape_stage_to_bytes(&ms::tape_stage_from_bytes(&p.tape_section).unwrap()),p.tape_section);
    assert_eq!(mw::state_stage_to_bytes(&mw::state_stage_from_bytes(&p.state_section).unwrap()),p.state_section);
    assert_eq!(mw::shift_stage_to_bytes(&mw::shift_stage_from_bytes(&p.shift_section).unwrap()),p.shift_section);
    assert_eq!(mw::store_stage_to_bytes(&mw::store_stage_from_bytes(&p.store_section).unwrap()),p.store_section);
    assert_eq!(ms::shout_stage_to_bytes(&ms::shout_stage_from_bytes(&p.shout_section).unwrap()),p.shout_section);
    let lq=output.len().max(1).next_power_of_two().trailing_zeros();
    let extra=c3::stage_extra_lens(p.log2_t,lq,vk.log_rows_rom);
    let (_,_,l)=pcs::mosaic_layout_for(vk.log_rows_rom,p.log2_t,&extra).unwrap();
    let plen=pcs::pcs_wire_len(&p.mosaic_section,l,0).unwrap();
    let pp=pcs::pcs_proof_from_bytes(&p.mosaic_section[..plen],p.log2_t,vk.log_rows_rom,&extra).unwrap();
    assert_eq!(pcs::pcs_proof_to_bytes(&pp,p.log2_t,vk.log_rows_rom,&extra),p.mosaic_section[..plen]);
    let rlen=u32::from_le_bytes(p.mosaic_section[plen..plen+4].try_into().unwrap()) as usize;
    let rom_log=((1usize<<vk.log_rows_rom)*(vk.cols_rom as usize).next_power_of_two()).max(1<<13).trailing_zeros();
    for (b,log) in [(&p.mosaic_section[plen+4..plen+4+rlen],rom_log),(&p.mosaic_section[plen+4+rlen..],vk.log_words_ram+6)] {
        let op=pcs::bit_table_opening_from_bytes(b,log-7,log as usize).unwrap();
        assert_eq!(pcs::bit_table_opening_to_bytes(&op,log-7),b);
    }
    let mut ts=mhash::Transcript::new(c3::C3_TRANSCRIPT);
    vs::verify_vs(vk.log_rows_rom,p.log2_t,&input,&vs::vs_proof_from_bytes(&p.vs_section).unwrap(),&mut ts).unwrap();
    ts.absorb_bytes(mhash::dom::VSO,&output);
    let rp=memwire::twist_stage_from_bytes(&p.regs_section).unwrap();
    let q:Vec<u128>=(0..6).map(|_|ts.challenge_field(mhash::dom::TWIST).0).collect();
    assert_eq!(q,rp.q);
    println!("CODECS_ROUNDTRIP_OK\tT={}\tretired={}\ta_rom={}\tlq={}\trom_log={}\tram0_log={}\tfirst_reg_q={:032x}",1u64<<p.log2_t,p.retired,vk.log_rows_rom,lq,rom_log,vk.log_words_ram+6,q[0]);
    for lt in [p.log2_t,20] {
        let lay=marith::layout::Layout::new(vk.log_rows_rom,30,lt);
        let ext=c3::stage_extra_lens(lt,lq,vk.log_rows_rom);
        let (ml,codes,l)=pcs::mosaic_layout_for(vk.log_rows_rom,lt,&ext).unwrap();
        let n=(l-mpcs::ringswitch::PACK_VARS) as u32;
        let par=mpcs::params::params_for_log_len(n);
        println!("GEOMETRY\tlt={lt}\ta_rom={}\tcols={}\tsegment_components={}\textra_components={}\tcomponents={}\tl={l}\tn={n}\tring_rounds={}\tdims={:?}",vk.log_rows_rom,lay.total_cols(),lay.seg_subcubes().len(),ext.len(),ml.n_components(),l-8,par.dims);
        for i in 0..ml.n_components() { println!("COMPONENT\t{lt}\t{i}\t{}\t{}\t{}",codes[i],ml.log_len(i),ml.block_start(i)); }
    }
}
