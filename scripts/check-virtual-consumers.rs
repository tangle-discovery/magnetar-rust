//! Native coordinated consumer forgery control. Run via check-virtual-consumers.py.
use mfield::{tower256::F256 as F, K};
use mprove::{
    c3,
    virtual_consumers::ConsumerProof,
    wire::{put_u32, PublicJson, SectionReader, Vk},
};
fn main() {
    let a = std::env::args().collect::<Vec<_>>();
    assert_eq!(a.len(), 5, "VK PUBLIC PROOF MUTATED");
    let vk = Vk::from_bytes(&std::fs::read(&a[1]).unwrap()).unwrap();
    let public = PublicJson::from_json(&std::fs::read_to_string(&a[2]).unwrap()).unwrap();
    let input = mprove::audit::decode_hex64(&public.input_hex).unwrap();
    let output = mprove::audit::decode_hex(&public.output_hex).unwrap();
    let bytes = std::fs::read(&a[3]).unwrap();
    c3::verify_c3(&vk, &input, &output, &bytes).expect("honest control");
    let mut p = c3::c3_from_bytes(&bytes).unwrap();
    let mut r = SectionReader::new(&p.shout_section);
    assert_eq!(r.u32().unwrap(), 1);
    let old = r.byte_blob().unwrap().to_vec();
    let mut proof = ConsumerProof::from_bytes(r.byte_blob().unwrap()).unwrap();
    assert!(r.done());
    let degree_sum: usize = proof
        .reductions
        .iter()
        .flat_map(|r| &r.rounds)
        .map(|r| r.len() - 1)
        .sum();
    println!(
        "CONSUMER_REDUCTIONS={} CONSUMER_DEGREE_SUM={degree_sum}",
        proof.reductions.len()
    );
    let last = proof.reductions.last_mut().expect("consumer reductions");
    assert_eq!(
        last.values.len(),
        3,
        "last consumer is bytecode: eq, OHF, ROM"
    );
    let product = last.values[1] * last.values[2];
    let scale = F { lo: K(7), hi: K(9) };
    last.values[1] = last.values[1] * scale;
    last.values[2] = last.values[2] * scale.inv();
    assert_eq!(
        last.values[1] * last.values[2],
        product,
        "coordinated terminal product is unchanged"
    );
    let mut section = Vec::new();
    put_u32(&mut section, 1);
    put_u32(&mut section, old.len() as u32);
    section.extend_from_slice(&old);
    let body = proof.to_bytes();
    put_u32(&mut section, body.len() as u32);
    section.extend_from_slice(&body);
    p.shout_section = section;
    let bad = c3::c3_to_bytes(&p);
    assert_eq!(bytes.len(), bad.len());
    let edits = bytes.iter().zip(&bad).filter(|(x, y)| x != y).count();
    assert!(edits > 1);
    std::fs::write(&a[4], &bad).unwrap();
    let rejected = c3::verify_c3(&vk, &input, &output, &bad)
        .expect_err("coordinated false auxiliary claims must reject");
    println!(
        "COORDINATED_CONSUMER_REJECTED=true product_preserved=true edits={edits} error={rejected}"
    );
    let extra = c3::stage_extra_lens(p.log2_t, p.log_l2, vk.log_rows_rom);
    let (_, codes, _) = mprove::pcs::mosaic_layout_for(vk.log_rows_rom, p.log2_t, &extra).unwrap();
    assert!(codes
        .iter()
        .all(|&c| !mprove::virtual_consumers::is_virtual(c)));
    println!("VIRTUAL_COMPONENTS_IN_G=0");
}
