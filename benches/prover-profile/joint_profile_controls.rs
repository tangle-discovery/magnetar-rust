//! Change one canonical joint opening at a time, retaining valid codec shapes.
//! Inputs are only key/proof/public; this tool never reads the guest program.
use mfield::{K, tower256::F256};
use mprove::{c3, pcs, wire::{PublicJson, Vk}};

fn main() {
    let a: Vec<_> = std::env::args().collect();
    assert_eq!(a.len(), 5, "VK PROOF PUBLIC OUTDIR");
    let vk=Vk::from_bytes(&std::fs::read(&a[1]).unwrap()).unwrap();
    let raw=std::fs::read(&a[2]).unwrap();
    let public=PublicJson::from_json(&std::fs::read_to_string(&a[3]).unwrap()).unwrap();
    let output_bytes=public.output_hex.len()/2;
    let log_l2=output_bytes.max(1).next_power_of_two().trailing_zeros();
    let mut p=c3::c3_from_bytes(&raw).unwrap(); p.log_l2=log_l2;
    let n=p.log2_t;let ar=vk.log_rows_rom;
    let extra=c3::stage_extra_lens(n,log_l2,ar);
    let width=mvm::rom::RomRow::width_bits(ar);
    let rom_n=(((1usize<<ar)*width.next_power_of_two()).max(1<<13).trailing_zeros())-7;
    let ram_n=vk.log_words_ram-1;
    let (_,_,bits)=pcs::mosaic_layout_for(ar,n,&extra).unwrap();
    let tp=pcs::total::terminal_parameters(ar,n,&extra,rom_n,ram_n).unwrap();
    let base=pcs::total::from_bytes(&p.mosaic_section,ar,n,&extra,rom_n,ram_n).unwrap();
    assert_eq!(base.evaluation.top.len(),3);
    let dims=tp.dims.iter().map(|&(mu,nu)|format!("[{mu},{nu}]")).collect::<Vec<_>>().join(",");
    let (layout,_,_)=pcs::mosaic_layout_for(ar,n,&extra).unwrap();
    println!("{{\"protocol\":\"totalpcs-v5\",\"log_t\":{n},\"a_rom\":{ar},\"G_log_bits\":{bits},\"G_log_packed_F128\":{},\"G_components\":{},\"ROM_log_packed_F128\":{rom_n},\"RAM0_log_packed_F128\":{ram_n},\"joint_rounds\":{},\"terminal_queries\":{},\"terminal_log_inv_rate\":{},\"terminal_basis\":\"{:?}\",\"terminal_dims\":[{}],\"top_query_counts\":{:?},\"terminal_bottom_fields\":{},\"mosaic_bytes\":{}}}",
        bits-7,layout.n_components(),base.evaluation.rounds.len(),tp.queries,tp.log_inv_rate,tp.basis,dims,
        base.evaluation.top.iter().map(|t|t.rows.len()).collect::<Vec<_>>(),
        base.evaluation.terminal.terminal.len(),p.mosaic_section.len());
    for (name,which) in [("source-G",0),("source-ROM",1),("source-RAM0",2),("shared-terminal",3)] {
        let mut changed=pcs::total::from_bytes(&p.mosaic_section,ar,n,&extra,rom_n,ram_n).unwrap();
        if which<3 {changed.evaluation.top[which].rows[0][0]=changed.evaluation.top[which].rows[0][0].add(K::ONE);}
        else {changed.evaluation.terminal.terminal[0]=changed.evaluation.terminal.terminal[0].add(F256::ONE);}
        let bytes=pcs::total::to_bytes(&changed,ar,n,&extra,rom_n,ram_n).unwrap();
        assert_eq!(bytes.len(),p.mosaic_section.len());
        let mut proof=c3::c3_from_bytes(&raw).unwrap();proof.log_l2=log_l2;proof.mosaic_section=bytes;
        let encoded=c3::c3_to_bytes(&proof);assert_eq!(encoded.len(),raw.len());assert_ne!(encoded,raw);
        std::fs::write(std::path::Path::new(&a[4]).join(format!("{name}.bin")),encoded).unwrap();
    }
}
