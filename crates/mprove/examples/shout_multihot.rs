//! Full production Shout-stage falsifier, with exact binding of every emitted claim.
//! On the inherited code --expect-legacy-accept demonstrates a complete H1..H6 failure.
//! After repair the default requires malicious rejection and honest acceptance.
use mfield::{tower256::F256, K};
use mhash::Transcript;
use mprove::memstages::*;

fn eval(bits: &[u8], pt: &[F256]) -> F256 {
    mpoly::mle_eval256(&bits.iter().map(|&b| K(b as u128)).collect::<Vec<_>>(), pt)
}
fn check(support: &[u64], pc: &[u8], fetch: &[u8], rom: &[u8]) -> bool {
    let st = ShoutStage::new(1, 2, 2);
    let legacy = std::env::args().any(|a| a == "--expect-legacy-accept");
    let prove = if legacy {
        prove_shout
    } else {
        mprove::shout256::prove_shout
    };
    let verify = if legacy {
        verify_shout
    } else {
        mprove::shout256::verify_shout
    };
    let (proof, p, rp) = prove(
        &st,
        fetch,
        pc,
        support,
        rom,
        7,
        1,
        8,
        1,
        &mut Transcript::new("shout-multihot-control"),
    )
    .unwrap();
    let bytes = shout_stage_to_bytes(&proof);
    let proof = shout_stage_from_bytes(&bytes).unwrap();
    let Ok((v, rv)) = verify(
        &st,
        1,
        1,
        8,
        7,
        3,
        &proof,
        &mut Transcript::new("shout-multihot-control"),
    ) else {
        return false;
    };
    assert_eq!(p, v, "prover/verifier claim mismatch");
    assert_eq!(rp, rv, "ROM claim mismatch");
    let mut ohf = vec![0u8; 8];
    for &i in support {
        ohf[i as usize] = 1;
    }
    for (code, point, value) in &v {
        let (bits, q) = if *code == AUX_OHF {
            (&ohf[..], point.clone())
        } else {
            // Segment order is column first; source is cycle first.
            let mut q = point[1..].to_vec();
            q.push(point[0]);
            (
                if *code == 7 {
                    fetch
                } else {
                    assert_eq!(*code, 8);
                    pc
                },
                q,
            )
        };
        assert_eq!(eval(bits, &q), *value, "unbound claim code {code}");
    }
    for (point, value) in &rv {
        assert_eq!(eval(rom, point), *value, "unbound ROM claim");
    }
    println!(
        "accepted: {} sumchecks, {} source-bound claims, {} ROM-bound claims, {} stage bytes",
        proof.scs.len(),
        v.len(),
        rv.len(),
        bytes.len()
    );
    true
}
fn main() {
    // Two cycles; address0; one fetched column. Rows1,2,3 all return1; row0 returns0.
    // Table is fixed before challenges. All address, fetch and ROM bit tables are Boolean.
    let pc = [0u8; 4];
    let rom = [0, 1, 1, 1, 0, 0, 0, 0];
    let honest_fetch = [0u8; 4];
    assert!(check(&[0, 1], &pc, &honest_fetch, &rom), "honest rejected");
    let bad_fetch = [1, 1, 0, 0];
    let legacy = std::env::args().any(|a| a == "--expect-legacy-accept");
    // Both rows select {1,2,3}; parity1, XOR-address0, all selected values1.
    let accepted = check(&[2, 3, 4, 5, 6, 7], &pc, &bad_fetch, &rom);
    assert_eq!(
        accepted, legacy,
        "multihot verdict differs from expected regime"
    );
    // Empty and even rows must be rejected by nonemptiness, with all remaining tables fixed.
    assert!(!check(&[], &pc, &honest_fetch, &rom), "empty accepted");
    assert!(
        !check(&[2, 3, 4, 5], &pc, &bad_fetch, &rom),
        "even multihot accepted"
    );
    // A genuine one-hot at address0 must reject the wrong fetched value (table-binding canary).
    assert!(
        !check(&[0, 1], &pc, &bad_fetch, &rom),
        "wrong table lookup accepted"
    );
    println!("SHOUT_CONTROLS_OK regime={} honest=accept multihot={} empty=reject even=reject wrong-rom=reject",
        if legacy {"legacy"} else {"repaired"}, if accepted {"accept"} else {"reject"});
}
