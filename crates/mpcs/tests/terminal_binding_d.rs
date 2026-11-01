//! Honest, malformed-bottom and modified-statement controls on the genuine
//! encoder/evaluation argument, for zero, one and two recursive levels.
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mpcs::{commit::{commit, LigeritoParams}, evalarg::{verify, LigeritoProver, LigeritoProof}, params::modeled_bytes_per_opening, rs::PcsBasis};
use mpoly::mle_eval256;

fn transcript(cm: &[u8; 32], r: &[F256], v: F256) -> Transcript {
    let mut tr = Transcript::new("terminal-oracle-binding-d");
    tr.absorb_bytes(dom::PCS, cm);
    for &x in r { tr.absorb_field256(dom::PCS, x); }
    tr.absorb_field256(dom::PCS, v);
    tr
}

#[test]
fn bottom_vector_is_checked_across_levels_bases_and_codec() {
    let mut accepted = 0;
    let mut rejected = 0;
    for basis in [PcsBasis::Lagrange, PcsBasis::Tensor] {
        for dims in [vec![(3,2)], vec![(5,2),(2,3)], vec![(7,2),(4,3),(2,2)]] {
            let p = LigeritoParams { dims, queries: 149, log_inv_rate: 3, basis };
            let n = (p.dims[0].0 + p.dims[0].1) as usize;
            let table: Vec<K> = (0..1usize<<n).map(|i| K(19 + i as u128 * 1009)).collect();
            let r: Vec<F256> = (0..n).map(|i| F256 { lo: K(31 + i as u128), hi: K(71 + 3*i as u128) }).collect();
            let v = mle_eval256(&table, &r);
            let (cm, _) = commit(&table, &p);
            let proof = LigeritoProver::new(p.clone(), table).open(&mut transcript(&cm, &r, v), &r, v);
            assert!(verify(&p, &cm, &r, v, &proof, &mut transcript(&cm, &r, v)));
            accepted += 1;
            let bytes = proof.to_bytes(&p);
            assert_eq!(bytes.len() as u64, modeled_bytes_per_opening(&p));
            assert_eq!(LigeritoProof::from_bytes(&bytes, &p).unwrap().to_bytes(&p), bytes);
            assert!(LigeritoProof::from_bytes(&bytes[..bytes.len()-1], &p).is_none());
            let mut extended = bytes.clone(); extended.push(0);
            assert!(LigeritoProof::from_bytes(&extended, &p).is_none());
            for kind in 0..4 {
                let mut changed = proof.clone();
                match kind {
                    0 => changed.terminal[0].hi = changed.terminal[0].hi + K::ONE,
                    1 => { changed.terminal.pop(); },
                    2 => changed.terminal.push(F256::ZERO),
                    _ => changed.w = changed.w + F256 { lo: K(3), hi: K(7) },
                }
                assert!(!verify(&p, &cm, &r, v, &changed, &mut transcript(&cm, &r, v)));
                rejected += 1;
            }
            let changed_value = v + F256 { lo: K(5), hi: K(11) };
            assert!(!verify(&p, &cm, &r, changed_value, &proof, &mut transcript(&cm, &r, changed_value)));
            rejected += 1;
            println!("TERMINAL_BYTES rows={} terminal={} total={}", p.dims.len(), 32*proof.terminal.len(), bytes.len());
        }
    }
    assert_eq!((accepted,rejected),(6,30));
    println!("TERMINAL_BINDING_HONEST={accepted} MODIFIED_REJECTED={rejected}");
}
