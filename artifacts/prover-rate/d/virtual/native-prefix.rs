//! Native exact-C3 VS claims -> prefix consumer -> independently evaluated
//! IncState leaves. C3 still commits all segments: this is integration evidence
//! for the proposed consumer, not activation of uncommitted C3 geometry.
use marith::layout::{Layout, SegId};
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mpoly::PolyId;
use mprove::{c3, protocol3, Vk};
use mspartan::consumer::{ConsumerPlan, PrefixState, SegmentRoute};
use msumcheck::BitTab;
use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(args.len(), 6, "native-prefix PROGRAM INPUT VK PROOF PUBLIC");
    let program_bytes = std::fs::read(&args[1]).unwrap();
    let prog = mvm::elf::load(&program_bytes).unwrap();
    let input: [u8; 32] = std::fs::read(&args[2]).unwrap().try_into().unwrap();
    let vk = Vk::from_bytes(&std::fs::read(&args[3]).unwrap()).unwrap();
    let proof_bytes = std::fs::read(&args[4]).unwrap();
    let mut proof = c3::c3_from_bytes(&proof_bytes).unwrap();
    let public = mprove::PublicJson::from_json(&std::fs::read_to_string(&args[5]).unwrap()).unwrap();
    proof.output = (0..public.output_hex.len()).step_by(2)
        .map(|i| u8::from_str_radix(&public.output_hex[i..i+2], 16).unwrap()).collect();
    c3::verify_c3_for_cycles(
        &vk,
        &input,
        &proof.output,
        &proof_bytes,
        proof.requested_cycles as u64,
    )
    .unwrap();
    let sys = protocol3::build_vs(&prog, &input, proof.requested_cycles as u64).unwrap();
    assert_eq!(sys.log_t, proof.log2_t);
    let layout = Layout::new(sys.a_rom, 30, sys.log_t);
    let replay = || {
        let mut ts = Transcript::new(c3::C3_TRANSCRIPT);
        c3::bind_c3_statement(
            &mut ts,
            &vk,
            &input,
            &proof.output,
            proof.log2_t,
            proof.retired,
            proof.requested_cycles,
            proof.mosaic_section[..32].try_into().unwrap(),
        )
        .unwrap();
        let vs = protocol3::vs_proof_from_bytes(&proof.vs_section).unwrap();
        let claims = protocol3::verify_vs(sys.a_rom, sys.log_t, &input, &vs, &mut ts).unwrap();
        (ts, claims)
    };
    let (mut tp, claims) = replay();
    let (mut tv, verifier_claims) = replay();
    let width = layout.alloc_width(SegId::IncState) as usize;
    let log_width = width.trailing_zeros() as usize;
    let n = sys.log_t as usize;
    let rows = 1usize << n;
    let base = layout.col_base(SegId::IncState) as usize;
    let mut packed = BitTab::zeroed(width * rows);
    let mut oracle = vec![K::ZERO; width * rows];
    for j in 0..rows {
        for b in 0..width {
            if sys.w_rows.bit(j, base + b) == 1 {
                packed.set_bit(b | j << log_width);
                oracle[b | j << log_width] = K::ONE;
            }
        }
    }
    let packed = Arc::new(packed);
    let mut receipts = Vec::new();
    let mut specs = Vec::new();
    for (slot, claim) in claims.iter().enumerate() {
        let inclusive = match claim.poly {
            PolyId::Segment(code) if code == SegId::StateIn.code() => false,
            PolyId::Segment(code) if code == SegId::StateOut.code() => true,
            _ => continue,
        };
        let initial: Vec<u8> = (0..width)
            .map(|b| {
                if b < sys.a_rom as usize {
                    ((vk.entry_micro_pc >> b) & 1) as u8
                } else {
                    0
                }
            })
            .collect();
        let spec = PrefixState::new(
            claim.poly,
            PolyId::Segment(SegId::IncState.code()),
            n,
            log_width,
            initial,
            inclusive,
        )
        .unwrap();
        let pf = spec.prove(claim, packed.clone(), &mut tp).unwrap();
        let bytes = spec.encode(&pf).unwrap();
        let pf = spec.decode(&bytes).unwrap();
        let receipt = spec.verify(&verifier_claims[slot], &pf, &mut tv).unwrap();
        let leaf = receipt.output();
        let native_point: Vec<F256> = leaf.point[n..]
            .iter()
            .chain(&leaf.point[..n])
            .copied()
            .collect();
        assert_eq!(leaf.value, mpoly::mle_eval256(&oracle, &native_point));
        println!(
            "STATE_PREFIX_NATIVE_PASS code={:?} log_t={} width={} payload_bytes={} leaf={:?}",
            claim.poly,
            n,
            width,
            bytes.len(),
            leaf.poly
        );
        specs.push((slot, spec));
        receipts.push((slot, receipt));
    }
    assert_eq!(receipts.len(), 2);
    assert_eq!(
        tp.challenge_field256(dom::PCS),
        tv.challenge_field256(dom::PCS)
    );
    // Proposed partial migration: state virtual, every other segment retains
    // inherited commitments. A separate full-paper registry must fail below.
    let partial_routes: Vec<_> = (0..claims.len())
        .map(|slot| {
            specs
                .iter()
                .find(|(s, _)| *s == slot)
                .map(|(_, p)| SegmentRoute::PrefixState(p.clone()))
                .unwrap_or(SegmentRoute::Direct)
        })
        .collect();
    let plan = ConsumerPlan::new(&sys.seg, n, partial_routes).unwrap();
    let pending = plan.resolve(&claims, &receipts).unwrap();
    assert_eq!(pending.consumer_outputs.len(), 2);
    assert_eq!(pending.direct.len(), claims.len() - 2);
    assert!(plan.resolve(&claims, &receipts[..1]).is_err());
    let full_routes: Vec<_> = claims
        .iter()
        .enumerate()
        .map(|(slot, c)| {
            if let Some((_, p)) = specs.iter().find(|(s, _)| *s == slot) {
                return SegmentRoute::PrefixState(p.clone());
            }
            match c.poly {
                PolyId::Segment(code) if code <= SegId::ShiftOut.code() => {
                    SegmentRoute::Pending("exact-input Twist/Router/Shout still required".into())
                }
                _ => SegmentRoute::Direct,
            }
        })
        .collect();
    let full = ConsumerPlan::new(&sys.seg, n, full_routes).unwrap();
    assert!(full.resolve(&claims, &receipts).is_err());
    println!("FULL_VIRTUAL_CONSUMER_COVERAGE=INCOMPLETE (fail-closed control)");
    println!("NATIVE_PREFIX_SCENARIO_PASS (C3 commitment geometry unchanged)");
}
