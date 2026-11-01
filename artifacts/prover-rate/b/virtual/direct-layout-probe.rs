//! Cryptographic source-selection controls for the root's direct-only patch.
use marith::layout::{Layout,SegId};
use mprove::{pcs::{virtual_boundary as b,ExtraTab},virtual_discharge as vd};
fn main(){
    let layout=Layout::new(6,30,2);
    let mut rows=vec![vec![0u8;layout.total_cols()as usize];4];
    let w=mspartan::WitnessBits::from_bits(&rows,layout.total_cols()as usize);
    let first=b::prepare(&w,6,2,vec![]).unwrap().cm_g;
    for seg in SegId::ORDER {
        if !vd::is_direct_segment(seg){
            let base=layout.col_base(seg)as usize;
            for row in &mut rows {for bit in 0..layout.alloc_width(seg)as usize {row[base+bit]^=1;}}
        }
    }
    let w=mspartan::WitnessBits::from_bits(&rows,layout.total_cols()as usize);
    let virtual_changed=b::prepare(&w,6,2,vec![]).unwrap().cm_g;
    assert_eq!(first,virtual_changed,"virtual bytes must never enter G");
    rows[0][layout.col_base(SegId::Alu)as usize]^=1;
    let w=mspartan::WitnessBits::from_bits(&rows,layout.total_cols()as usize);
    let direct_changed=b::prepare(&w,6,2,vec![]).unwrap().cm_g;
    assert_ne!(first,direct_changed,"direct bytes must enter G");
    let zero=b::prepare(&w,6,2,vec![(990,ExtraTab::Bytes(vec![0;8]))]).unwrap().cm_g;
    let mut bits=vec![0;8];bits[0]=1;
    let one=b::prepare(&w,6,2,vec![(990,ExtraTab::Bytes(bits))]).unwrap().cm_g;
    assert_ne!(zero,one,"auxiliary bytes must enter G");
    assert!(b::geometry(6,2,&[(SegId::Fetch.code(),12)]).is_err());
    assert!(b::geometry(6,2,&[(990,3),(990,3)]).is_err());
    let g=b::geometry(6,2,&[]).unwrap();
    assert!(g.iter().all(|c|match c.poly{mpoly::PolyId::Segment(i)=>vd::is_direct_segment(SegId::from_code(i).unwrap()),_=>false}));
    println!("DIRECT_ONLY_G_PASS virtual_changes_same_root=true direct_change_new_root=true auxiliary_change_new_root=true hidden_virtual_rejected=true duplicate_rejected=true components={}",g.len());
}
