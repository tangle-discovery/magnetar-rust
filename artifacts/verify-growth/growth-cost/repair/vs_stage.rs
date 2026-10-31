//! Real-trace subprotocol gate using the exact repaired sources, with the
//! preserved application assembly/codec as a test fixture. No production edits.
//! Full C3 memory/PCS/CLI integration remains a separate required gate.
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mprove::{c3, protocol3, wire};
use mspartan::virtual_spartan::{virtual_spartan_prove, virtual_spartan_verify};
use mspartan::{DualRelations, R1cs, Segment, SegmentLayout, SimdR1cs, VirtualProof, WitnessBits};
fn base(b: &baseline_spartan::R1cs) -> R1cs {
    R1cs::new(b.a.clone(), b.b.clone(), b.c.clone(), b.w_vars, b.x_vars).unwrap()
}
fn dual(d: &baseline_spartan::DualRelations) -> DualRelations {
    DualRelations::new(
        SimdR1cs::new(base(&d.bin.base), d.bin.log_q).unwrap(),
        SimdR1cs::new(base(&d.fld.base), d.fld.log_q).unwrap(),
    )
    .unwrap()
}
fn layout(l: &baseline_spartan::SegmentLayout) -> SegmentLayout {
    SegmentLayout::new(
        l.segments
            .iter()
            .map(|s| Segment {
                id: s.id,
                log_len: s.log_len,
                suffix: s.suffix,
                padding: s.padding,
            })
            .collect(),
    )
    .unwrap()
}
fn proof(p: baseline_spartan::VirtualProof) -> VirtualProof {
    VirtualProof {
        outer: p.outer,
        v: p.v,
        inner: p.inner,
        v_w: p.v_w,
        v_seg: p.v_seg,
    }
}
fn encode(p: &VirtualProof) -> Vec<u8> {
    protocol3::vs_proof_to_bytes(&baseline_spartan::VirtualProof {
        outer: p.outer.clone(),
        v: p.v,
        inner: p.inner.clone(),
        v_w: p.v_w,
        v_seg: p.v_seg.clone(),
    })
}
fn prefix(a_rom: u32, log_t: u32, input: &[u8; 32]) -> Transcript {
    let mut ts = Transcript::new(c3::C3_TRANSCRIPT);
    ts.absorb_u32(dom::VSO, a_rom);
    ts.absorb_u32(dom::VSO, log_t);
    ts.absorb_bytes(dom::VSO, input);
    ts
}
fn public_x(input: &[u8; 32], len: usize) -> Vec<K> {
    let mut x = vec![K::ZERO; len];
    for j in 0..len.min(256) {
        x[j] = K(((input[j / 8] >> (j % 8)) & 1) as u128);
    }
    x
}
fn main() -> std::process::ExitCode {
    let a: Vec<String> = std::env::args().collect();
    let mode = a.get(1).map(String::as_str).unwrap_or("");
    let offset = if mode == "prove" { 1 } else { 0 };
    let vk = wire::Vk::from_bytes(&std::fs::read(&a[2 + offset]).unwrap()).unwrap();
    let public =
        wire::PublicJson::from_json(&std::fs::read_to_string(&a[3 + offset]).unwrap()).unwrap();
    let input = mprove::audit::decode_hex64(&public.input_hex).unwrap();
    if mode == "prove" {
        let program = mvm::elf::load(&std::fs::read(&a[2]).unwrap()).unwrap();
        let sys = protocol3::build_vs(&program, &input, 4096).unwrap();
        let d = dual(&sys.dual);
        let l = layout(&sys.seg);
        assert_eq!(sys.x, public_x(&input, d.bin.base.x_vars));
        let rows = sys.w_rows.rows();
        let vars = sys.w_rows.w_vars();
        let row_words = vars.div_ceil(128);
        let mut words = vec![0u128; rows * row_words];
        for u in 0..rows {
            for j in 0..vars {
                words[u * row_words + j / 128] |= (sys.w_rows.bit(u, j) as u128) << (j % 128);
            }
        }
        let w = WitnessBits::from_packed(words, row_words, rows, vars);
        let p = virtual_spartan_prove(
            &d,
            &l,
            &mut prefix(vk.log_rows_rom, sys.log_t, &input),
            &w,
            &sys.x,
        )
        .unwrap();
        let mut bytes = sys.log_t.to_le_bytes().to_vec();
        bytes.extend_from_slice(&encode(&p));
        std::fs::write(&a[5], &bytes).unwrap();
        println!(
            "REAL_TRACE_VS_PROVED T={} bytes={}",
            1usize << sys.log_t,
            bytes.len()
        );
        return std::process::ExitCode::SUCCESS;
    }
    let bytes = std::fs::read(&a[4]).unwrap();
    let (log_t, p) = if mode == "verify-frozen" {
        let c = c3::c3_from_bytes(&bytes).unwrap();
        (
            c.log2_t,
            proof(protocol3::vs_proof_from_bytes(&c.vs_section).unwrap()),
        )
    } else {
        let t = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        (
            t,
            proof(protocol3::vs_proof_from_bytes(&bytes[4..]).unwrap()),
        )
    };
    let (old_d, old_l, _) = protocol3::build_dual_relation(vk.log_rows_rom, log_t).unwrap();
    let d = dual(&old_d);
    let l = layout(&old_l);
    let x = public_x(&input, d.bin.base.x_vars);
    if mode == "mutate" {
        let mut ts = prefix(vk.log_rows_rom, log_t, &input);
        let n = d.log_q() + d.log_m();
        for _ in 0..n {
            ts.challenge_field256(dom::VS_TAU_BIN);
        }
        for _ in 0..n {
            ts.challenge_field256(dom::VS_TAU_FLD);
        }
        let r = ts.challenge_field256(dom::VS_RINST);
        let mut changed = p;
        for (c, delta) in
            changed.outer[0][0]
                .iter_mut()
                .zip([F256::ZERO, r, r + F256::ONE, F256::ONE])
        {
            *c = *c + delta;
        }
        let mut out = log_t.to_le_bytes().to_vec();
        out.extend_from_slice(&encode(&changed));
        std::fs::write(&a[5], &out).unwrap();
        let edits = bytes.iter().zip(&out).filter(|(a, b)| a != b).count();
        println!("REAL_TRACE_VS_ADAPTIVE_MUTANT edits={edits}");
        return std::process::ExitCode::SUCCESS;
    }
    assert!(mode == "verify" || mode == "verify-frozen");
    match virtual_spartan_verify(&d, &l, &mut prefix(vk.log_rows_rom, log_t, &input), &x, &p) {
        Ok(claims) => {
            println!("REAL_TRACE_VS_ACCEPT claims={}", claims.len());
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            println!("REAL_TRACE_VS_REJECT {e:?}");
            std::process::ExitCode::from(2)
        }
    }
}
