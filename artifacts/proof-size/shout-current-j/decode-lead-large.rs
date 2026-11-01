//! Codec audit of retained lead bytes. This is not proof verification.
use mprove::c3::{c3_from_bytes, c3_to_bytes};
use mprove::memstages::{sc_to_bytes, shout_stage_from_bytes, shout_stage_to_bytes};
use mprove::Vk;

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let bytes = std::fs::read(&args[1]).expect("proof bytes");
    let key_bytes = std::fs::read(&args[2]).expect("key bytes");
    let key = Vk::from_bytes(&key_bytes).expect("key decode");
    assert_eq!(key.to_bytes(), key_bytes);
    let proof = c3_from_bytes(&bytes).expect("strict C3 decode");
    assert_eq!(c3_to_bytes(&proof), bytes, "C3 exact-byte roundtrip");
    let shout = shout_stage_from_bytes(&proof.shout_section).expect("Shout decode");
    assert_eq!(shout_stage_to_bytes(&shout), proof.shout_section);
    let n = proof.log2_t as usize;
    let a = key.log_rows_rom as usize;
    let w = key.cols_rom.next_power_of_two().trailing_zeros() as usize;
    assert_eq!(shout.scs.len(), 2);
    let collision = &shout.scs[0];
    let lookup = &shout.scs[1];
    assert_eq!(collision.rounds.len(), n);
    assert!(collision.rounds.iter().all(|r| r.len() == 5));
    assert_eq!(collision.finals.len(), 7);
    assert_eq!(lookup.rounds.len(), n + a + w);
    assert!(lookup.rounds.iter().all(|r| r.len() == 3));
    assert_eq!(lookup.finals.len(), 21);
    let mut sc_sizes = vec![];
    let mut high_limbs = 0;
    for sc in &shout.scs {
        let coefficients: usize = sc.rounds.iter().map(Vec::len).sum();
        let expected = 8 + 4 * sc.rounds.len() + 32 * (coefficients + sc.finals.len());
        assert_eq!(sc_to_bytes(sc).len(), expected);
        sc_sizes.push(expected);
        high_limbs += sc.rounds.iter().flatten().chain(&sc.finals)
            .filter(|x| x.canonical_bytes()[16..].iter().any(|&b| b != 0)).count();
    }
    let formula = 924 + 264 * n + 100 * (a + w);
    assert_eq!(proof.shout_section.len(), formula);
    assert_eq!(4 + 8 + sc_sizes.iter().sum::<usize>(), formula);
    assert!(high_limbs > 0);
    assert!(shout_stage_from_bytes(&proof.shout_section[..3]).is_err());
    assert!(shout_stage_from_bytes(&proof.shout_section[..formula - 1]).is_err());
    let mut extended = proof.shout_section.clone();
    extended.push(0);
    assert!(shout_stage_from_bytes(&extended).is_err());
    println!("{{\"proof_bytes\":{},\"n\":{},\"a\":{},\"w\":{},\"retired\":{},\"requested\":{},\"shout_bytes\":{},\"collision_rounds\":{},\"lookup_rounds\":{},\"collision_coefficients\":{},\"lookup_coefficients\":{},\"collision_finals\":7,\"lookup_finals\":21,\"collision_bytes\":{},\"lookup_bytes\":{},\"nonzero_high_limbs\":{},\"codec_rejections\":3}}",
        bytes.len(), n, a, w, proof.retired, proof.requested_cycles, formula,
        collision.rounds.len(), lookup.rounds.len(), 5*n, 3*(n+a+w),
        sc_sizes[0], sc_sizes[1], high_limbs);
    println!("LEAD_LARGE_NATIVE_CODEC_PASS");
}
