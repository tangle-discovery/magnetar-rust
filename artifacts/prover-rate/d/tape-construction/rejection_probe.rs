//! Current C3 tape reduction and residual authentication controls.
use mfield::{tower256::F256, K};
use mprove::{audit, c3, memstages as tape, wire};
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let vk = wire::Vk::from_bytes(&std::fs::read(&args[1]).unwrap()).unwrap();
    let public = wire::PublicJson::from_json(&std::fs::read_to_string(&args[2]).unwrap()).unwrap();
    let input = audit::decode_hex64(&public.input_hex).unwrap();
    let output = audit::decode_hex(&public.output_hex).unwrap();
    let bytes = std::fs::read(&args[3]).unwrap();
    c3::verify_c3(&vk, &input, &output, &bytes).expect("honest native proof");
    let proof = c3::c3_from_bytes(&bytes).unwrap();
    for (name, change) in [("round", 0), ("public-final", 1), ("residual-d4", 2)] {
        let mut p = c3::c3_from_bytes(&bytes).unwrap();
        let mut t = tape::tape_stage_from_bytes(&p.tape_section).unwrap();
        match change {
            0 => t.scs[0].rounds[0][0] = t.scs[0].rounds[0][0].add(F256::ONE),
            1 => t.scs[0].finals[0] = t.scs[0].finals[0].add(F256::ONE),
            _ => t.d4 = t.d4.add(F256::ONE),
        }
        p.tape_section = tape::tape_stage_to_bytes(&t);
        let err = c3::verify_c3(&vk, &input, &output, &c3::c3_to_bytes(&p)).unwrap_err();
        println!("REJECT {name}: {err}");
        if change == 2 { assert!(err.contains("mosaic"), "D4 must reach PCS authentication: {err}"); }
    }
    let mut wrong_input = input; wrong_input[0] ^= 1;
    assert!(c3::verify_c3(&vk, &wrong_input, &output, &bytes).is_err());
    let mut wrong_output = output.clone();
    if wrong_output.is_empty() { wrong_output.push(0); } else { wrong_output[0] ^= 1; }
    assert!(c3::verify_c3(&vk, &input, &wrong_output, &bytes).is_err());
    if output.len() > 1 {
        let mut reordered = output.clone(); reordered.reverse();
        if reordered != output { assert!(c3::verify_c3(&vk, &input, &reordered, &bytes).is_err()); }
    }
    assert!(c3::verify_c3_for_cycles(&vk, &input, &output, &bytes, proof.requested_cycles as u64 + 1).is_err());
    let mut extended=output.clone(); extended.push(0);
    assert!(c3::verify_c3(&vk,&input,&extended,&bytes).is_err());
    if !output.is_empty() { assert!(c3::verify_c3(&vk,&input,&output[..output.len()-1],&bytes).is_err()); }
    for mode in [0,1,2] {
        let mut p=c3::c3_from_bytes(&bytes).unwrap();
        let mut t=tape::tape_stage_from_bytes(&p.tape_section).unwrap();
        match mode {
            0=>t.scs.swap(0,1),
            1=>{t.scs.pop();},
            _=>t.d4=t.d4.add(F256{lo:K::ZERO,hi:K::ONE}),
        }
        p.tape_section=tape::tape_stage_to_bytes(&t);
        assert!(c3::verify_c3(&vk,&input,&output,&c3::c3_to_bytes(&p)).is_err());
        println!("REJECT tape-order/length/high-residual mode={mode}");
    }
    let mut invalid = proof.tape_section.clone(); invalid.push(0);
    assert!(tape::tape_stage_from_bytes(&invalid).is_err());
    println!("TAPE_NATIVE_REJECTION_PASS");
}
