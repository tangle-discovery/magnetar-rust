//! Caller-owned points must reach the existing sparse memory identities.
use mfield::{tower256::F256 as F, K};
use mhash::Transcript;
use mmem::twist::TwistTrace;
use mprove::memwire256::{self as tw, AddressBitsRequest, TwistRequest, TwistStageParams};
use std::collections::HashMap;

fn point(seed: u128, n: usize) -> Vec<F> {
    (0..n)
        .map(|i| F {
            lo: K(seed + i as u128 * 41),
            hi: K(97 * seed + i as u128),
        })
        .collect()
}
fn word(q: &[F], word: u64) -> F {
    let weights = mpoly::eq_table256(q);
    (0..64)
        .filter(|&bit| word >> bit & 1 != 0)
        .fold(F::ZERO, |sum, bit| sum.add(weights[bit]))
}

#[test]
fn requested_values_and_address_bits_are_proved_at_the_actual_full_field_point() {
    for regs in [true, false] {
        let (a, d, p) = if regs { (6, 2, 2) } else { (30, 3, 1) };
        let reads = if regs {
            vec![vec![2, 10, 32, 5], vec![0, 2, 2, 10]]
        } else {
            vec![vec![0, 1 << 27, 1 << 28, 1 << 29]]
        };
        let writes = if regs {
            vec![5, 10, 32, 0]
        } else {
            vec![1 << 28, 0, 1 << 27, 1 << 29]
        };
        let entries = if regs {
            vec![]
        } else {
            vec![(0, 0x1234), (1 << 28, 0x8899)]
        };
        let trace = TwistTrace {
            a,
            n: 2,
            read_addrs: reads,
            write_addrs: writes,
            incs: vec![0x55, 0x66, 0x77, 0],
            m0: vec![0],
        };
        let params = TwistStageParams {
            a,
            d,
            n: 2,
            p,
            log_words: 6,
            regs,
            inc_code: if regs {
                tw::AUX_INC_REGS
            } else {
                tw::AUX_INC_RAM
            },
            prior_row_low: false,
        };
        let q = point(3, 6);
        let row = point(37, 2);
        let mut cells: HashMap<_, _> = entries.iter().copied().collect();
        if regs {
            cells.insert(mmem::twist::REG_SP_INDEX, mmem::twist::REG_SP_WORD);
        }
        let mut columns = vec![vec![]; p + 1];
        for j in 0..4 {
            for s in 0..p {
                columns[s].push(word(
                    &q,
                    cells.get(&trace.read_addrs[s][j]).copied().unwrap_or(0),
                ));
            }
            let index = trace.write_addrs[j];
            let new = cells.get(&index).copied().unwrap_or(0) ^ trace.incs[j];
            columns[p].push(word(&q, new));
            cells.insert(index, new);
        }
        let request = TwistRequest {
            q,
            row,
            priors: columns
                .iter()
                .map(|c| mpoly::fold_table256(c, &point(37, 2)))
                .collect(),
        };
        let codes: Vec<_> = (0..=p).map(|i| 10 + i as u32).collect();
        let mut tp = Transcript::new("twist-request-contract");
        let out = tw::twist_stage_prove_at(
            &mut tp,
            &trace,
            &params,
            &entries,
            codes.clone(),
            !regs,
            &request,
        )
        .unwrap();
        let proof = tw::twist_stage_from_bytes(&tw::twist_stage_to_bytes(&out.proof)).unwrap();
        let mut tv = Transcript::new("twist-request-contract");
        let (claims, addresses) =
            tw::twist_stage_verify_at(&mut tv, &params, &codes, &proof, !regs, &request).unwrap();
        assert_eq!(addresses.len(), p + 1);
        assert_eq!(claims.len(), out.claims.len());
        assert!(
            claims.iter().all(|c| !codes.contains(&c.code)),
            "requested virtual priors must be discharged, not committed again"
        );
        assert_eq!(tp.challenge_field256(0), tv.challenge_field256(0));
        for changed in [
            TwistRequest {
                q: point(4, 6),
                row: request.row.clone(),
                priors: request.priors.clone(),
            },
            TwistRequest {
                q: request.q.clone(),
                row: point(38, 2),
                priors: request.priors.clone(),
            },
            TwistRequest {
                q: request.q.clone(),
                row: request.row.clone(),
                priors: vec![F::ONE; p + 1],
            },
        ] {
            let mut tv = Transcript::new("twist-request-contract");
            assert!(
                tw::twist_stage_verify_at(&mut tv, &params, &codes, &proof, !regs, &changed)
                    .is_err()
            );
        }
        let point = point(79, 2);
        let bits = (0..a)
            .map(|bit| {
                let column: Vec<_> = trace.read_addrs[0]
                    .iter()
                    .map(|&index| F::from_k(K(((index >> bit) & 1) as u128)))
                    .collect();
                mpoly::fold_table256(&column, &point)
            })
            .collect();
        let request = AddressBitsRequest {
            sequence: 0,
            point,
            bits,
        };
        let mut tp = Transcript::new("address-request-contract");
        let (proof, residual, query) =
            tw::address_bits_prove_at(&mut tp, &trace, &params, &request).unwrap();
        let mut tv = Transcript::new("address-request-contract");
        let (claims, verified_query) =
            tw::address_bits_verify_at(&mut tv, &params, &request, &proof).unwrap();
        assert_eq!(query.point, verified_query.point);
        assert_eq!(claims.len(), d);
        assert_eq!(residual.len(), d);
        for claim in &claims {
            let (_, table) = out
                .aux
                .iter()
                .find(|(code, _)| *code == claim.code)
                .unwrap();
            assert_eq!(
                mprove::memstages::mle_eval_bits256(table, &claim.point),
                claim.value
            );
        }
        assert_eq!(tp.challenge_field256(0), tv.challenge_field256(0));
        let mut changed = AddressBitsRequest {
            sequence: 0,
            point: request.point.clone(),
            bits: request.bits.clone(),
        };
        changed.bits[a - 1] = changed.bits[a - 1].add(F::ONE);
        let mut tv = Transcript::new("address-request-contract");
        assert!(tw::address_bits_verify_at(&mut tv, &params, &changed, &proof).is_err());
    }
    println!("TWIST_REQUESTS register=PASS full_width_ram=PASS supplied_point=BOUND supplied_values=BOUND modified_request=REJECT");
}
