//! Native full C3 checks for the lifted tape, with no guest replay in verification.
use mfield::{tower256::F256, K};
use mprove::{audit, c3, memstages, wire};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    assert_eq!(a.len(), 5, "control VK PUBLIC PROOF OTHER_VK");
    let vk = wire::Vk::from_bytes(&std::fs::read(&a[1]).unwrap()).unwrap();
    let public = wire::PublicJson::from_json(&std::fs::read_to_string(&a[2]).unwrap()).unwrap();
    let input = audit::decode_hex64(&public.input_hex).unwrap();
    let output = audit::decode_hex(&public.output_hex).unwrap();
    let bytes = std::fs::read(&a[3]).unwrap();
    c3::verify_c3(&vk, &input, &output, &bytes).expect("honest native proof");
    println!("TAPE_F256_HONEST_ACCEPTS");
    for which in ["d4-high-limb", "round-high-limb"] {
        let mut p = c3::c3_from_bytes(&bytes).unwrap();
        let mut tape = memstages::tape_stage_from_bytes(&p.tape_section).unwrap();
        let delta = F256 { lo: K::ZERO, hi: K::ONE };
        if which == "d4-high-limb" { tape.d4 = tape.d4.add(delta); }
        else { tape.scs[0].rounds[0][0] = tape.scs[0].rounds[0][0].add(delta); }
        p.tape_section = memstages::tape_stage_to_bytes(&tape);
        let err = c3::verify_c3(&vk, &input, &output, &c3::c3_to_bytes(&p)).expect_err("modified high limb must reject");
        println!("TAPE_F256_REJECT {which}: {err}");
    }
    let mut wrong = output.clone(); wrong[0] ^= 1;
    println!("TAPE_F256_REJECT wrong-output: {}", c3::verify_c3(&vk, &input, &wrong, &bytes).expect_err("wrong output"));
    let other = wire::Vk::from_bytes(&std::fs::read(&a[4]).unwrap()).unwrap();
    println!("TAPE_F256_REJECT cross-key: {}", c3::verify_c3(&other, &input, &output, &bytes).expect_err("wrong key"));
    println!("NATIVE_TAPE_F256_CONTROLS_PASS");
}
