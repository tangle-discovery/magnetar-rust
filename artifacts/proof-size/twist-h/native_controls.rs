//! Native verification controls for the F256 Twist consumer adapters.
use mfield::{tower256::F256, K};
use mprove::{audit, c3, twist256, wire};
use std::{fs, path::Path};
fn high(x: &mut F256) {
    x.hi = x.hi + K::ONE;
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(args.len(), 3, "probe NATIVE_DIR OUT");
    let native = Path::new(&args[1]);
    let out = Path::new(&args[2]);
    fs::create_dir_all(out).unwrap();
    let vk = wire::Vk::from_bytes(&fs::read(native.join("vk.bin")).unwrap()).unwrap();
    let public =
        wire::PublicJson::from_json(&fs::read_to_string(native.join("public.json")).unwrap())
            .unwrap();
    let input = audit::decode_hex64(&public.input_hex).unwrap();
    let output = audit::decode_hex(&public.output_hex).unwrap();
    let original = fs::read(native.join("proof.bin")).unwrap();
    c3::verify_c3(&vk, &input, &output, &original).expect("native honest control");
    let proof = c3::c3_from_bytes(&original).unwrap();
    for stage in 0..3 {
        let stage_name = ["registers", "ram", "scan"][stage];
        let bytes = match stage {
            0 => &proof.regs_section,
            1 => &proof.ram_section,
            _ => &proof.scan_section,
        };
        let base = twist256::twist_stage_from_bytes(bytes).unwrap();
        assert!(base.q.iter().all(|x| x.hi != K::ZERO), "full-width q");
        assert!(
            base.i3.rho.iter().all(|x| x.hi != K::ZERO),
            "full-width sumcheck point"
        );
        assert_eq!(*bytes, twist256::twist_stage_to_bytes(&base));
        for case in 0..9 {
            let mut p = c3::c3_from_bytes(&original).unwrap();
            let mut mutated = base.clone();
            let name = match case {
                0 => {
                    high(&mut mutated.q[0]);
                    "high-q"
                }
                1 => {
                    high(&mut mutated.r_j[0]);
                    "high-cycle-point"
                }
                2 => {
                    high(&mut mutated.prior[0]);
                    "high-prior"
                }
                3 => {
                    high(&mut mutated.i3.sc.rounds[0].0[0]);
                    "high-round-message"
                }
                4 => {
                    high(&mut mutated.i3.sc.claims[0].value);
                    "high-component-claim"
                }
                5 => {
                    high(&mut mutated.bitbind[0].bits[0]);
                    "high-address-bit"
                }
                6 => {
                    mutated.i1[0].rho.clear();
                    "missing-address-point"
                }
                7 => {
                    mutated.i3.sc.claims.push(mutated.i3.sc.claims[0].clone());
                    "duplicate-address-id"
                }
                _ => {
                    for x in &mut mutated.q {
                        x.hi = K::ZERO;
                    }
                    "projected-q"
                }
            };
            let changed = twist256::twist_stage_to_bytes(&mutated);
            match stage {
                0 => p.regs_section = changed,
                1 => p.ram_section = changed,
                _ => p.scan_section = changed,
            };
            let changed = c3::c3_to_bytes(&p);
            assert_ne!(changed, original);
            let err = c3::verify_c3(&vk, &input, &output, &changed)
                .expect_err("modified native proof accepted");
            let label = format!("{stage_name}-{name}");
            fs::write(out.join(format!("{label}.bin")), changed).unwrap();
            println!("REJECT {label}: {err}");
        }
    }
    println!("TWIST_NATIVE_CONTROLS_PASS honest=1 rejected=27");
}
