use marith::layout::{Layout, SegId};
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mprove::{pcs, state_continuity as sc};

fn prefix(cm: &[u8; 32]) -> Transcript {
    let mut t = Transcript::new("state-continuity-PCS-seam-probe/v1");
    t.absorb_bytes(dom::PCS, cm);
    t
}

fn rotate(claims: &[sc::ComponentClaim], log_t: usize) -> Vec<sc::ComponentClaim> {
    claims.iter().map(|(code, p, v)| {
        let mut q = p[log_t..].to_vec();
        q.extend_from_slice(&p[..log_t]);
        (*code, q, *v)
    }).collect()
}

fn main() {
    let a_rom = 3;
    let log_t = 3;
    let count = 1usize << log_t;
    let width = a_rom + 33;
    let initial = 5u128; // trusted entry PC, halted=retired=0
    let output: Vec<u128> = (0..count)
        .map(|i| ((i as u128 + 9) * 0x1234567 ^ ((i as u128 + 1) << 31)) & ((1u128 << width) - 1))
        .collect();
    let mut input = vec![initial];
    input.extend_from_slice(&output[..count - 1]);
    let layout = Layout::new(a_rom, 30, log_t);
    let columns = layout.total_cols() as usize;
    let mut rows = vec![vec![0u8; columns]; count];
    for (segment, words) in [(SegId::StateIn, &input), (SegId::StateOut, &output)] {
        let base = layout.col_base(segment) as usize;
        for (row, &word) in words.iter().enumerate() {
            for bit in 0..width as usize {
                rows[row][base + bit] = ((word >> bit) & 1) as u8;
            }
        }
    }
    let witness = mspartan::WitnessBits::from_bits(&rows, columns);
    let prepared = pcs::prepare_pcs(&witness, a_rom, log_t, vec![]).unwrap();
    let cm = prepared.cm_g;
    let mut tp = prefix(&cm);
    let (proof, raw) = sc::prove(&mut tp, width, initial, &input, &output).unwrap();
    let encoded = proof.to_bytes();
    assert_eq!(encoded.len(), 64 + 96 * log_t as usize);
    let decoded = sc::StateContinuityProof::from_bytes(&encoded, log_t).unwrap();
    let mut tv = prefix(&cm);
    let replay = sc::verify(&mut tv, log_t, width, initial, &decoded).unwrap();
    assert_eq!(raw, replay);
    assert!(raw.iter().any(|(_, p, v)| v.hi != K::ZERO || p.iter().any(|r| r.hi != K::ZERO)));
    let mapped = rotate(&raw, log_t as usize);
    // This byte-table oracle is independent of the continuity module's
    // cycle-first authenticated() test and of build_g_direct's packed path.
    let (components, codes) = pcs::g_components(&rows, a_rom, log_t, vec![]).unwrap();
    let eval = |claim: &sc::ComponentClaim| {
        let index = codes.iter().position(|&c| c == claim.0).unwrap();
        let table: Vec<K> = components[index].iter().map(|&b| K(b as u128)).collect();
        mpoly::mle_eval256(&table, &claim.1)
    };
    let raw_matches = raw.iter().filter(|c| eval(c) == c.2).count();
    let mapped_matches = mapped.iter().filter(|c| eval(c) == c.2).count();
    assert_eq!(raw_matches, 0, "degraded unrotated points must fail this fixture");
    assert_eq!(mapped_matches, 2, "both claims must match the actual segment tables");
    // The production PCS checks at least one VS claim per committed component.
    // Supply actual oracle evaluations for every component, in layout order;
    // these fixture claims do not assert that the rows satisfy CPU R1CS.
    let coverage: Vec<mpoly::VirtualClaim> = codes.iter().zip(&components).enumerate()
        .map(|(i, (&code, bits))| {
            let len = bits.len().trailing_zeros() as usize;
            let column_vars = len - log_t as usize;
            let native: Vec<_> = (0..len).map(|k| F256 {
                lo: K((3 + i * 19 + k * 7) as u128),
                hi: K((5 + i * 11 + k * 13) as u128),
            }).collect();
            let table: Vec<K> = bits.iter().map(|&b| K(b as u128)).collect();
            let value = mpoly::mle_eval256(&table, &native);
            let mut point = native[column_vars..].to_vec();
            point.extend_from_slice(&native[..column_vars]);
            mpoly::VirtualClaim { poly: mpoly::PolyId::Segment(code), point, value }
        }).collect();
    let opening = pcs::open_prepared_pcs(prepared, &coverage, &mapped, &mut tp).unwrap();
    let mapped_replay = rotate(&replay, log_t as usize);
    pcs::verify_pcs_after_commit(a_rom, log_t, &[], &coverage, &mapped_replay, &opening, &mut tv).unwrap();
    assert_eq!(tp.challenge_field256(dom::PCS), tv.challenge_field256(dom::PCS));
    for i in 0..2 {
        let mut tr = prefix(&cm);
        let cs = sc::verify(&mut tr, log_t, width, initial, &decoded).unwrap();
        let mut degraded = rotate(&cs, log_t as usize);
        degraded[i] = raw[i].clone();
        assert!(pcs::verify_pcs_after_commit(a_rom, log_t, &[], &coverage, &degraded, &opening, &mut tr).is_err());
        let mut tr = prefix(&cm);
        let cs = sc::verify(&mut tr, log_t, width, initial, &decoded).unwrap();
        let mut degraded = rotate(&cs, log_t as usize);
        degraded[i].2 = degraded[i].2.add(F256::ONE);
        assert!(pcs::verify_pcs_after_commit(a_rom, log_t, &[], &coverage, &degraded, &opening, &mut tr).is_err());
    }
    let mut broken = input.clone();
    broken[4] ^= 1;
    assert!(sc::prove(&mut prefix(&cm), width, initial, &broken, &output).is_err());
    let mut wrong_initial = input.clone();
    wrong_initial[0] ^= 1;
    assert!(sc::prove(&mut prefix(&cm), width, initial, &wrong_initial, &output).is_err());
    println!("STATE_CONTINUITY_PCS_SEAM_PASS raw_matches={raw_matches}/2 rotated_matches={mapped_matches}/2 honest_opening=accepted broken_adjacent=rejected wrong_initial=rejected proof_bytes={}", encoded.len());
}
