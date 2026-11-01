//! Native generated-CPU scenarios for the private, unactivated consumer.
//! This test compiles the owned module without changing lib/C3 ownership.
#![allow(dead_code)]
#[path = "../src/tape_consumer.rs"]
mod tape_consumer;

use mfield::{tower256::F256, K};
use mhash::Transcript;
use mspartan::WitnessBits;
use marith::layout::{Layout, SegId};
use tape_consumer::*;

fn point(n: usize, seed: u128) -> Vec<F256> {
    (0..n).map(|i| F256 { lo: K((seed + i as u128 + 7).rotate_left(43)),
        hi: K((seed + i as u128 + 29).rotate_left(91)) }).collect()
}
fn addi(rd: u32, rs1: u32, imm: i32) -> u32 {
    (((imm as u32) & 4095) << 20) | (rs1 << 15) | (rd << 7) | 0x13
}
fn guest(writes: &[u32], reads: bool) -> mvm::elf::Program {
    let mut words = Vec::new();
    if reads {
        for off in [8, 0, 31, 32, -1, 8, 30] {
            words.extend([addi(10, 0, off), addi(17, 0, 2), 0x73]);
        }
    }
    for (i, &length) in writes.iter().enumerate() {
        words.extend([addi(10, 0, (0x321 + i * 13) as i32), addi(11, 0, length as i32),
            addi(17, 0, 3), 0x73]);
    }
    words.extend([addi(10, 0, 0), addi(17, 0, 93), 0x73]);
    let code = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let elf = mvm::elf::testutil::build_test_elf(0x1000, &[(0x1000, mvm::elf::PF_R | mvm::elf::PF_X, code)]);
    mvm::elf::load(&elf).unwrap()
}
fn witness(prog: &mvm::elf::Program, log_t: u32) -> (WitnessBits, Layout, [u8; 32], Vec<u8>) {
    let input = std::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(7));
    let exp = mvm::virt::expand(prog).unwrap();
    let mut records = Vec::new();
    let out = match mvm::micro::run_micro_with(prog, &exp, input, 1 << log_t,
        &mut |r| records.push(r.clone())).unwrap() {
        mvm::micro::MicroEnd::Halted { output, .. } => output,
        _ => panic!("generated program did not halt"),
    };
    let sys = mprove::protocol3::build_vs_with_records(prog, &records, &input).unwrap();
    assert_eq!(sys.log_t, log_t);
    (sys.w_rows, Layout::new(sys.a_rom, 30, sys.log_t), input, out)
}
fn roots(layout: &Layout) -> Vec<SourceRoot> {
    required_sources(layout.a_rom, layout.log_t).unwrap().into_iter()
        .map(|key| SourceRoot { key, root: [0x67; 32] }).collect()
}

/// Independent ordinary multilinear fold, with no equality-table or consumer code.
fn direct(table: Vec<F256>, p: &[F256]) -> F256 {
    assert_eq!(table.len(), 1 << p.len());
    let mut table = table;
    for &r in p {
        for i in 0..table.len()/2 {
            table[i] = table[2*i].add(r.mul(table[2*i].add(table[2*i+1])));
        }
        table.truncate(table.len()/2);
    }
    table[0]
}
fn incoming(w: &WitnessBits, layout: &Layout, p: Vec<F256>) -> ComponentClaim {
    let base = layout.col_base(SegId::Tape) as usize;
    let table = (0..w.rows()*128).map(|i|
        F256::from_k(K(w.bit(i/128, base+i%128) as u128))).collect();
    let value = direct(table, &p);
    (SegId::Tape.code(), p, value)
}
fn assert_source_values(w: &WitnessBits, residual: &ConditionalReduction) {
    for c in &residual.claims {
        let width = 1usize << c.source.key.column_vars;
        let base = c.source.key.absolute_start as usize;
        let table = (0..w.rows()*width).map(|i|
            F256::from_k(K(w.bit(i/width, base+i%width) as u128))).collect();
        assert_eq!(direct(table, &c.point), c.value, "source {:?}", c.source.key);
        assert!(c.point[c.source.key.column_vars as usize..].iter().all(|r| r.hi != K::ZERO));
    }
    assert_eq!(residual.conditional_error_numerator, 11*w.rows().trailing_zeros() as u64+1);
    assert!(residual.premises.contains(&RequiredPremise::Full64EcallA1Register11ThirdRead));
    assert!(residual.require_production_authentication().is_err());
}
fn roundtrip(w: &WitnessBits, layout: &Layout, input: &[u8;32], output: &[u8], claim: &ComponentClaim)
    -> (TapeConsumerProof, ConditionalReduction) {
    let sources = roots(layout);
    let statement = Statement { a_rom: layout.a_rom, log_t: layout.log_t, input, output,
        incoming: claim, sources: &sources };
    let (proof, a) = prove(&statement, w, &mut Transcript::new("Tape-consumer-native-props")).unwrap();
    let b = verify(&statement, &proof, &mut Transcript::new("Tape-consumer-native-props")).unwrap();
    assert_eq!(a, b);
    assert_source_values(w, &b);
    assert!(proof.tape.rounds.iter().all(|r| r.len() == 4));
    assert!(proof.semantics.rounds.iter().all(|r| r.len() == 8));
    (proof, b)
}

#[test]
fn full_domain_tape_and_exact_source_points_on_real_generated_cpu() {
    for (writes, reads) in [(vec![], false), (vec![], true), ((1..=8).collect(), true)] {
        let (w, layout, input, output) = witness(&guest(&writes, reads), 7);
        let claim = incoming(&w, &layout, point(7+layout.log_t as usize, 39));
        roundtrip(&w, &layout, &input, &output, &claim);
    }
}

#[test]
fn full_claim_points_roots_and_final_messages_fail_closed() {
    let (w, layout, input, output) = witness(&guest(&[1,3,8], true), 7);
    let claim = incoming(&w, &layout, point(14, 57));
    let (proof, _) = roundtrip(&w, &layout, &input, &output, &claim);
    let sources = roots(&layout);
    let rejection = |c: &ComponentClaim, s: &[SourceRoot], p: &TapeConsumerProof, out: &[u8]| {
        let statement = Statement { a_rom: layout.a_rom, log_t: layout.log_t, input: &input,
            output: out, incoming: c, sources: s };
        assert!(verify(&statement, p, &mut Transcript::new("Tape-consumer-native-props")).is_err());
    };
    let mut bad = claim.clone(); bad.2 = bad.2.add(F256::ONE); rejection(&bad, &sources, &proof, &output);
    bad = claim.clone(); bad.1[1] = bad.1[1].add(F256::ONE); rejection(&bad, &sources, &proof, &output);
    bad = claim.clone(); bad.0 = SegId::Alu.code(); rejection(&bad, &sources, &proof, &output);
    bad = claim.clone(); bad.1.pop(); rejection(&bad, &sources, &proof, &output);
    let mut sr = sources.clone(); sr.pop(); rejection(&claim, &sr, &proof, &output);
    sr = sources.clone(); sr[0].root[0] ^= 1; rejection(&claim, &sr, &proof, &output);
    sr = sources.clone(); sr[0].key.absolute_start ^= 1; rejection(&claim, &sr, &proof, &output);
    let mut p = proof.clone(); p.tape.evaluations[0] = p.tape.evaluations[0].add(F256::ONE);
    rejection(&claim, &sources, &p, &output);
    p = proof.clone(); p.semantics.rounds[0][0].hi.0 ^= 1; rejection(&claim, &sources, &p, &output);
    p = proof.clone(); p.semantics.evaluations.pop(); rejection(&claim, &sources, &p, &output);
    let mut out = output.clone(); out[0] ^= 1; rejection(&claim, &sources, &proof, &out);
}
