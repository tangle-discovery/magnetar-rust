//! Real VS output is partitioned without a commitment fallback for virtuals.
use marith::layout::SegId;
use mfield::{tower256::F256 as F,K};
use mhash::Transcript;
use mpoly::PolyId;
use mprove::virtual_consumer::{Inventory,Owner};

#[test]
fn real_vs_inventory_covers_each_virtual_owner_and_preserves_direct_order() {
    let root=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../guests/committed/fibonacci.elf");
    let program=mvm::elf::load(&std::fs::read(root).unwrap()).unwrap();
    let input=[0u8;32];
    let system=mprove::protocol3::build_vs(&program,&input,8192).unwrap();
    let (proof,_)=mprove::protocol3::prove_vs(&system,&input,&mut Transcript::new("virtual-inventory-real-guest")).unwrap();
    let claims=mprove::protocol3::verify_vs(system.a_rom,system.log_t,&input,&proof,
        &mut Transcript::new("virtual-inventory-real-guest")).unwrap();
    assert!(Inventory::from_vs(system.a_rom,system.log_t,&claims[..claims.len()-1]).is_err());
    let mut wrong=claims.clone();wrong[0].point.pop();
    assert!(Inventory::from_vs(system.a_rom,system.log_t,&wrong).is_err());
    let mut inventory=Inventory::from_vs(system.a_rom,system.log_t,&claims).unwrap();
    let mut total=0;
    // A real downstream shift-source query has column-first coordinates.
    let column=vec![F::ONE;6];let rows=vec![F::ZERO;system.log_t as usize];
    let layout=marith::layout::Layout::new(system.a_rom,30,system.log_t);
    let bit=system.w_rows.bit(0,layout.col_base(SegId::Rs1v) as usize+63);
    let stage=(SegId::Rs1v.code(),column.iter().chain(&rows).copied().collect(),F::from_k(K(bit as u128)));
    inventory.add_stage(stage.clone()).unwrap();
    for own in Owner::ORDER {
        let (components,requests)=inventory.take(own).unwrap();
        assert!(!components.is_empty());
        total+=requests.len();
        let tables=inventory.packed_tables(&components,&system.w_rows).unwrap();
        for request in &requests {
            let i=components.iter().position(|c|c.id==request.poly).unwrap();
            let values:Vec<K>=(0..tables[i].bits).map(|b|K(tables[i].bit(b) as u128)).collect();
            assert_eq!(mpoly::mle_eval256(&values,&request.point),request.value);
        }
        assert!(inventory.take(own).is_err());
        if own==Owner::Registers {assert!(inventory.add_stage(stage.clone()).is_err());}
    }
    let (direct,direct_stage)=inventory.finish().unwrap();
    assert!(direct_stage.is_empty());
    assert_eq!(total+direct.len(),claims.len()+1);
    let mut next=0;
    for q in direct {
        let found=claims[next..].iter().position(|c|c.poly==q.poly&&c.point==q.point&&c.value==q.value).unwrap();
        next+=found+1;
        let PolyId::Segment(code)=q.poly else{panic!("not segment")};
        assert!(mprove::virtual_consumer::owner(SegId::from_code(code).unwrap()).unwrap().is_none());
    }
    let unfinished=Inventory::from_vs(system.a_rom,system.log_t,&claims).unwrap();
    assert!(unfinished.finish().is_err());
}
