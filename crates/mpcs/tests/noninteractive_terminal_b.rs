//! Controls for the proposed terminal interface; no production proof forging.
#[path="../../../artifacts/noninteractive-b/terminal-consumer.rs"]
mod terminal;

use terminal::{TerminalTable,TerminalError,RowRepresentation};
use mfield::{K,tower256::F256};
use mhash::{Transcript,dom};
use mpcs::{commit::{encode_matrix_basis,EncodedMatrix},evalarg::split_table,rs::PcsBasis};

fn fixture(basis:PcsBasis,paired:bool)->(Vec<K>,EncodedMatrix,Vec<F256>,Vec<F256>,Vec<F256>,F256) {
    let source:Vec<F256>=(0..32).map(|i|F256{lo:K(3+i),hi:if paired{K(123+7*i)}else{K::ZERO}}).collect();
    let r=[F256{lo:K(5),hi:K(11)},F256{lo:K(17),hi:K(29)}];
    let weights=mpoly::eq_table256(&r);
    let values:Vec<F256>=source.chunks_exact(4).map(|v|v.iter().zip(&weights)
        .fold(F256::ZERO,|a,(&v,&w)|a+v*w)).collect();
    let packed=if paired{split_table(&source)}else{source.iter().map(|v|v.lo).collect()};
    let matrix=encode_matrix_basis(&packed,3,if paired{3}else{2},3,basis);
    let target:Vec<F256>=(0..8).map(|i|F256{lo:K(37+i),hi:K(41+3*i)}).collect();
    let claim=target.iter().zip(&values).fold(F256::ZERO,|a,(&g,&v)|a+g*v);
    (packed,matrix,weights,values,target,claim)
}

#[test]
fn direct_terminal_accepts_genuine_openings_in_both_bases_and_representations() {
    for basis in [PcsBasis::Tensor,PcsBasis::Lagrange] {
        for paired in [false,true] {
            let (packed,matrix,weights,values,target,claim)=fixture(basis,paired);
            let mut tr=Transcript::new("proposed-terminal-v2");
            tr.absorb_bytes(dom::PCS,&matrix.root());
            let repr=if paired{RowRepresentation::ComponentSplit}else{RowRepresentation::BaseField};
            let mut table=TerminalTable::new(&mut tr,matrix.root(),3,3,basis,values,target,claim,weights,repr).unwrap();
            let queries=table.draw_queries(149).unwrap();
            let openings=matrix.open_rows(&queries,&packed);
            assert_eq!(table.finish(&openings),Ok(()));
        }
    }
}

#[test]
fn direct_terminal_rejects_wrong_public_inner_product() {
    let (packed,matrix,weights,values,target,claim)=fixture(PcsBasis::Tensor,true);
    let mut tr=Transcript::new("proposed-terminal-v2");
    let mut table=TerminalTable::new(&mut tr,matrix.root(),3,3,PcsBasis::Tensor,values,target,claim+F256::ONE,weights,RowRepresentation::ComponentSplit).unwrap();
    let queries=table.draw_queries(149).unwrap();
    assert_eq!(table.finish(&matrix.open_rows(&queries,&packed)),Err(TerminalError::InnerProduct));
}

#[test]
fn direct_terminal_rejects_changed_table_and_changed_merkle_row() {
    let (packed,matrix,weights,mut values,target,claim)=fixture(PcsBasis::Tensor,true);
    values[0]=values[0]+F256::ONE;
    let mut tr=Transcript::new("proposed-terminal-v2");
    let mut table=TerminalTable::new(&mut tr,matrix.root(),3,3,PcsBasis::Tensor,values,target,claim,weights.clone(),RowRepresentation::ComponentSplit).unwrap();
    let queries=table.draw_queries(149).unwrap();
    let openings=matrix.open_rows(&queries,&packed);
    assert_eq!(table.finish(&openings),Err(TerminalError::RowEquality));
    let (_,_,_,values,target,claim)=fixture(PcsBasis::Tensor,true);
    let mut tr=Transcript::new("proposed-terminal-v2");
    let mut table=TerminalTable::new(&mut tr,matrix.root(),3,3,PcsBasis::Tensor,values,target,claim,weights.clone(),RowRepresentation::ComponentSplit).unwrap();
    let queries=table.draw_queries(149).unwrap();
    let mut openings=matrix.open_rows(&queries,&packed);openings[0].0[0]=openings[0].0[0]+K::ONE;
    assert_eq!(table.finish(&openings),Err(TerminalError::MerkleOpening));
}

#[test]
fn direct_terminal_refuses_missing_shapes_and_duplicate_query_phase() {
    let (_,matrix,weights,values,target,claim)=fixture(PcsBasis::Tensor,true);
    let mut tr=Transcript::new("proposed-terminal-v2");
    let table=TerminalTable::new(&mut tr,matrix.root(),3,3,PcsBasis::Tensor,values.clone(),target.clone(),claim,weights.clone(),RowRepresentation::ComponentSplit).unwrap();
    assert_eq!(table.finish(&[]),Err(TerminalError::NotQueried));
    assert!(matches!(TerminalTable::new(&mut tr,matrix.root(),3,3,PcsBasis::Tensor,values[..7].to_vec(),target.clone(),claim,weights.clone(),RowRepresentation::ComponentSplit),Err(TerminalError::Geometry)));
    let mut table=TerminalTable::new(&mut tr,matrix.root(),3,3,PcsBasis::Tensor,values,target,claim,weights.clone(),RowRepresentation::ComponentSplit).unwrap();
    table.draw_queries(16).unwrap();
    assert_eq!(table.draw_queries(16),Err(TerminalError::AlreadyQueried));
}

#[test]
fn terminal_vector_is_absorbed_before_query_stream() {
    let (_,matrix,weights,values,target,claim)=fixture(PcsBasis::Tensor,true);
    let mut a=Transcript::new("proposed-terminal-v2");
    let mut b=Transcript::new("proposed-terminal-v2");
    {
        let mut table=TerminalTable::new(&mut a,matrix.root(),3,3,PcsBasis::Tensor,values.clone(),target.clone(),claim,weights.clone(),RowRepresentation::ComponentSplit).unwrap();
        table.draw_queries(16).unwrap();
    }
    let mut changed=values;changed[0]=changed[0]+F256::ONE;
    {
        let mut table=TerminalTable::new(&mut b,matrix.root(),3,3,PcsBasis::Tensor,changed,target,claim,weights.clone(),RowRepresentation::ComponentSplit).unwrap();
        table.draw_queries(16).unwrap();
    }
    assert_ne!(a.challenge_field256(dom::PCS),b.challenge_field256(dom::PCS));
}

#[test]
fn terminal_codec_uses_exact_geometry_and_rejects_extra_or_short_bytes() {
    let (packed,matrix,weights,values,target,claim)=fixture(PcsBasis::Lagrange,true);
    let bytes=TerminalTable::encode_values(&values);
    assert_eq!(bytes.len(),8*32);
    for (i,v) in values.iter().enumerate() { assert_eq!(&bytes[32*i..32*i+32],&v.canonical_bytes()); }
    let mut tr=Transcript::new("proposed-terminal-v2");
    let mut table=TerminalTable::from_bytes(&mut tr,matrix.root(),3,3,PcsBasis::Lagrange,&bytes,target.clone(),claim,weights.clone(),RowRepresentation::ComponentSplit).unwrap();
    let queries=table.draw_queries(149).unwrap();
    assert_eq!(table.finish(&matrix.open_rows(&queries,&packed)),Ok(()));
    let mut tr=Transcript::new("proposed-terminal-v2");
    assert!(matches!(TerminalTable::from_bytes(&mut tr,matrix.root(),3,3,PcsBasis::Lagrange,&bytes[..255],target.clone(),claim,weights.clone(),RowRepresentation::ComponentSplit),Err(TerminalError::OpeningShape)));
    let mut extra=bytes;extra.push(0);
    assert!(matches!(TerminalTable::from_bytes(&mut tr,matrix.root(),3,3,PcsBasis::Lagrange,&extra,target,claim,weights,RowRepresentation::ComponentSplit),Err(TerminalError::OpeningShape)));
}
