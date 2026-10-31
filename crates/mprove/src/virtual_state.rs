//! Original-point state consumer from the committed IncState prefix.
//!
//! For every bit, StateIn(j)=Init+sum_{k<j} IncState(k) and
//! StateOut(j)=Init+sum_{k<=j} IncState(k), over characteristic two.
//! This is the fixed-address special case of BinaryTwist's history identity.
//! It consumes VS, continuity and initial-state claims without a state
//! commitment or an additional root. Existing state constraints remain.
use crate::virtual_bytecode::Claim;
use crate::wire::{put_fields256, put_u32, SectionReader};
use marith::layout::SegId;
use mfield::{tower256::F256 as F, K};
use mhash::{dom, Transcript};
use msumcheck::{CFactor, SumcheckVerifier};
use std::sync::Arc;

#[derive(Clone, Copy, Debug)]
pub struct Geometry {
    pub log_t: usize,
    pub width: usize,
    pub column_vars: usize,
    pub initial: u128,
}

#[derive(Clone, Debug)]
pub struct Proof {
    pub rounds: Vec<Vec<F>>,
    pub increments: Vec<F>,
}

pub fn owns(code: u32) -> bool {
    code == SegId::StateIn.code() || code == SegId::StateOut.code()
}
fn is_output(code: u32) -> bool {
    code == SegId::StateOut.code()
}

impl Geometry {
    fn check(self, inputs: &[Claim]) -> Result<(), String> {
        if self.log_t > 24
            || self.width == 0
            || self.width > 128
            || self.column_vars > 7
            || (1usize << self.column_vars) < self.width
            || (self.width < 128 && self.initial >> self.width != 0)
            || inputs.is_empty()
            || inputs
                .iter()
                .any(|(c, p, _)| !owns(*c) || p.len() != self.column_vars + self.log_t)
        {
            return Err("virtual state input geometry".into());
        }
        Ok(())
    }
}

/// MLE of the public unsigned comparator [left<right], LSB-first points.
pub fn less_than(left: &[F], right: &[F]) -> Result<F, String> {
    if left.len() != right.len() {
        return Err("virtual state comparator shape".into());
    }
    let mut equal = F::ONE;
    let mut total = F::ZERO;
    for i in (0..left.len()).rev() {
        total = total.add(equal.mul(F::ONE.add(left[i])).mul(right[i]));
        equal = equal.mul(F::ONE.add(left[i]).add(right[i]));
    }
    Ok(total)
}

fn word_value(word: u128, column: &[F]) -> F {
    let weights = mpoly::eq_table256(column);
    weights.iter().enumerate().fold(
        F::ZERO,
        |s, (b, &w)| if (word >> b) & 1 == 1 { s.add(w) } else { s },
    )
}

fn boundary(g: Geometry, input: &Claim) -> bool {
    !is_output(input.0) && input.1[g.column_vars..].iter().all(|r| *r == F::ZERO)
}

fn bind_inputs(
    g: Geometry,
    inputs: &[Claim],
    ts: &mut Transcript,
) -> Result<Vec<(usize, F)>, String> {
    let mut v = vec![F::from_k(K(g.initial))];
    let mut shape = vec![
        g.log_t as u64,
        g.width as u64,
        g.column_vars as u64,
        inputs.len() as u64,
    ];
    for (c, p, y) in inputs {
        shape.push(*c as u64);
        v.extend_from_slice(p);
        v.push(*y);
    }
    msumcheck::absorb_frame(ts, dom::TWIST, b"virtual-state-inputs-v1", &shape, 0, &v);
    let mut active = Vec::new();
    for (i, c) in inputs.iter().enumerate() {
        if boundary(g, c) {
            if c.2 != word_value(g.initial, &c.1[..g.column_vars]) {
                return Err("virtual state initial value".into());
            }
        } else {
            active.push((i, ts.challenge_field256(dom::TWIST)));
        }
    }
    Ok(active)
}

fn bind_terminals(proof: &Proof, ts: &mut Transcript) {
    msumcheck::absorb_frame(
        ts,
        dom::TWIST,
        b"virtual-state-terminals-v1",
        &[proof.rounds.len() as u64],
        0,
        &proof.increments,
    );
}

fn claims(proof: &Proof, rho: &[F]) -> Vec<Claim> {
    proof
        .increments
        .iter()
        .map(|&v| (SegId::IncState.code(), rho.to_vec(), v))
        .collect()
}

fn column_weight(g: Geometry, original: &[F], point: &[F]) -> F {
    let left = mpoly::eq_table256(original);
    let right = mpoly::eq_table256(point);
    (0..g.width).fold(F::ZERO, |s, b| s.add(left[b].mul(right[b])))
}

pub fn prove(
    g: Geometry,
    inputs: &[Claim],
    increment_words: &[u128],
    ts: &mut Transcript,
) -> Result<(Proof, Vec<Claim>), String> {
    g.check(inputs)?;
    let t = 1usize << g.log_t;
    if increment_words.len() != t
        || (g.column_vars < 7
            && increment_words
                .iter()
                .any(|w| *w >> (1usize << g.column_vars) != 0))
    {
        return Err("virtual state increment shape".into());
    }
    let active = bind_inputs(g, inputs, ts)?;
    if active.is_empty() {
        let proof = Proof {
            rounds: vec![],
            increments: vec![],
        };
        bind_terminals(&proof, ts);
        return Ok((proof, vec![]));
    }
    let mut bits = msumcheck::BitTab::zeroed((1usize << g.column_vars) * t);
    for (j, &word) in increment_words.iter().enumerate() {
        for b in 0..1usize << g.column_vars {
            if (word >> b) & 1 == 1 {
                bits.set_bit(b + (j << g.column_vars));
            }
        }
    }
    let inc = CFactor::tab8p(Arc::new(bits), (0..g.column_vars + g.log_t).collect());
    let mut products = Vec::new();
    for &(i, a) in &active {
        let (c, p, _) = &inputs[i];
        let eqj = mpoly::eq_table256(&p[g.column_vars..]);
        let mut weights = vec![F::ZERO; t];
        let mut suffix = F::ZERO;
        for j in (0..t).rev() {
            if is_output(*c) {
                suffix = suffix.add(eqj[j]);
                weights[j] = a.mul(suffix);
            } else {
                weights[j] = a.mul(suffix);
                suffix = suffix.add(eqj[j]);
            }
        }
        let mut columns = mpoly::eq_table256(&p[..g.column_vars]);
        columns[g.width..].fill(F::ZERO); // virtual state padding is fixed, even if IncState padding is nonzero
        products.push(vec![
            inc.clone(),
            CFactor::Tab {
                src: Arc::new(columns),
                pos: (0..g.column_vars).collect(),
            },
            CFactor::Tab {
                src: Arc::new(weights),
                pos: (g.column_vars..g.column_vars + g.log_t).collect(),
            },
        ]);
    }
    let mut rec = crate::memstages::RecordingBridge {
        ts,
        chal: vec![],
        dom: dom::TWIST,
    };
    let (rounds, finals) = msumcheck::prove_compact(
        products,
        g.column_vars + g.log_t,
        &mut rec,
        dom::TWIST,
        msumcheck::engine_threads(),
    )
    .map_err(|e| format!("virtual state prove: {e}"))?;
    let proof = Proof {
        rounds,
        increments: vec![finals[0][0]],
    };
    let out = claims(&proof, &rec.chal);
    bind_terminals(&proof, rec.ts);
    Ok((proof, out))
}

pub fn verify(
    g: Geometry,
    inputs: &[Claim],
    proof: &Proof,
    ts: &mut Transcript,
) -> Result<Vec<Claim>, String> {
    g.check(inputs)?;
    let active = bind_inputs(g, inputs, ts)?;
    if proof.increments.len() != usize::from(!active.is_empty())
        || proof.rounds.len()
            != if active.is_empty() {
                0
            } else {
                g.column_vars + g.log_t
            }
    {
        return Err("virtual state proof shape".into());
    }
    if active.is_empty() {
        bind_terminals(proof, ts);
        return Ok(vec![]);
    }
    let total = active.iter().fold(F::ZERO, |s, &(i, a)| {
        s.add(
            a.mul(
                inputs[i]
                    .2
                    .add(word_value(g.initial, &inputs[i].1[..g.column_vars])),
            ),
        )
    });
    let mut check = SumcheckVerifier::new(total, g.column_vars + g.log_t);
    for r in &proof.rounds {
        check
            .round(ts, dom::TWIST, r, 2)
            .map_err(|e| format!("virtual state round: {e}"))?;
    }
    let rho = &check.challenges;
    let mut end = F::ZERO;
    for &(i, a) in &active {
        let (c, p, _) = &inputs[i];
        let row = &p[g.column_vars..];
        let mut w = less_than(&rho[g.column_vars..], row)?;
        if is_output(*c) {
            w = w.add(mpoly::eq_points256(&rho[g.column_vars..], row));
        }
        end = end.add(
            a.mul(column_weight(g, &p[..g.column_vars], &rho[..g.column_vars]))
                .mul(w),
        );
    }
    check
        .final_check(end.mul(proof.increments[0]))
        .map_err(|e| format!("virtual state terminal: {e}"))?;
    let out = claims(proof, rho);
    bind_terminals(proof, ts);
    Ok(out)
}

pub fn to_bytes(proof: &Proof) -> Vec<u8> {
    let mut b = vec![];
    put_u32(&mut b, proof.rounds.len() as u32);
    for r in &proof.rounds {
        put_fields256(&mut b, r);
    }
    put_u32(&mut b, proof.increments.len() as u32);
    put_fields256(&mut b, &proof.increments);
    b
}

pub fn from_bytes(bytes: &[u8], g: Geometry, inputs: &[Claim]) -> Result<Proof, String> {
    g.check(inputs)?;
    let active = inputs.iter().filter(|c| !boundary(g, c)).count();
    let mut r = SectionReader::new(bytes);
    let nr = r.u32().map_err(|e| e.to_string())? as usize;
    if nr
        != if active == 0 {
            0
        } else {
            g.column_vars + g.log_t
        }
    {
        return Err("virtual state wire rounds".into());
    }
    let rounds = (0..nr)
        .map(|_| r.fields256(3).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    let nf = r.u32().map_err(|e| e.to_string())? as usize;
    if nf != usize::from(active != 0) {
        return Err("virtual state wire terminals".into());
    }
    let increments = r.fields256(nf).map_err(|e| e.to_string())?;
    if !r.done() {
        return Err("virtual state trailing bytes".into());
    }
    Ok(Proof { rounds, increments })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn point(n: usize, seed: u32) -> Vec<F> {
        let mut ts = Transcript::new("virtual-state-oracle");
        ts.absorb_u32(dom::TWIST, seed);
        (0..n).map(|_| ts.challenge_field256(dom::TWIST)).collect()
    }
    fn eval_words(words: &[u128], p: &[F], columns: usize) -> F {
        let ec = mpoly::eq_table256(&p[..columns]);
        let er = mpoly::eq_table256(&p[columns..]);
        words.iter().enumerate().fold(F::ZERO, |s, (j, w)| {
            s.add(er[j].mul(ec.iter().enumerate().fold(F::ZERO, |v, (b, e)| {
                if (w >> b) & 1 == 1 {
                    v.add(*e)
                } else {
                    v
                }
            })))
        })
    }
    #[test]
    fn virtual_state_comparator_matches_independent_boolean_cube() {
        for n in 0..=5 {
            let l = point(n, 100 + n as u32);
            let r = point(n, 200 + n as u32);
            let el = mpoly::eq_table256(&l);
            let er = mpoly::eq_table256(&r);
            let mut expected = F::ZERO;
            for i in 0..1usize << n {
                for j in i + 1..1usize << n {
                    expected = expected.add(el[i].mul(er[j]));
                }
            }
            assert_eq!(less_than(&l, &r).unwrap(), expected);
        }
        println!(
            "VIRTUAL_STATE F256 strict-prefix kernel matches independent Boolean comparator cube"
        );
    }
    #[test]
    fn virtual_state_original_points_and_public_initial_value_reduce_to_increments() {
        let g = Geometry {
            log_t: 5,
            width: 39,
            column_vars: 6,
            initial: 17,
        };
        let t = 1 << g.log_t;
        let increments: Vec<u128> = (0..t)
            .map(|j| (0x1b57_93a5u128 * (j as u128 * 2 + 1)) & ((1u128 << g.width) - 1))
            .collect();
        let (mut ins, mut outs, mut value) = (vec![], vec![], g.initial);
        for inc in &increments {
            ins.push(value);
            value ^= inc;
            outs.push(value);
        }
        let mut inputs = vec![];
        for (i, code) in [
            SegId::StateIn,
            SegId::StateOut,
            SegId::StateIn,
            SegId::StateOut,
        ]
        .into_iter()
        .enumerate()
        {
            let p = point(g.column_vars + g.log_t, i as u32);
            let v = eval_words(
                if code == SegId::StateIn { &ins } else { &outs },
                &p,
                g.column_vars,
            );
            inputs.push((code.code(), p, v));
        }
        let mut init = point(g.column_vars, 20);
        init.extend(vec![F::ZERO; g.log_t]);
        inputs.push((
            SegId::StateIn.code(),
            init.clone(),
            eval_words(&ins, &init, g.column_vars),
        ));
        let start = || {
            let mut ts = Transcript::new("virtual-state-consumer");
            ts.absorb_bytes(dom::PCS, &[35; 32]);
            ts
        };
        let mut tp = start();
        let (proof, claims) = prove(g, &inputs, &increments, &mut tp).unwrap();
        let proof = from_bytes(&to_bytes(&proof), g, &inputs).unwrap();
        let mut tv = start();
        let checked = verify(g, &inputs, &proof, &mut tv).unwrap();
        assert_eq!(claims, checked);
        assert_eq!(checked.len(), 1);
        assert_eq!(
            tp.challenge_field256(dom::PCS),
            tv.challenge_field256(dom::PCS)
        );
        for (c, p, v) in &checked {
            assert_eq!(*c, SegId::IncState.code());
            assert_eq!(*v, eval_words(&increments, p, g.column_vars));
        }
        for i in 0..inputs.len() {
            let mut bad = inputs.clone();
            bad[i].2 = bad[i].2.add(F {
                lo: K::ZERO,
                hi: K::ONE,
            });
            assert!(verify(g, &bad, &proof, &mut start()).is_err());
        }
        for i in 0..4 {
            let mut bad = inputs.clone();
            bad[i].1[g.column_vars] = bad[i].1[g.column_vars].add(F {
                lo: K::ZERO,
                hi: K::ONE,
            });
            assert!(verify(g, &bad, &proof, &mut start()).is_err());
        }
        let mut bad = proof.clone();
        bad.increments[0] = bad.increments[0].add(F {
            lo: K::ZERO,
            hi: K::ONE,
        });
        assert!(verify(g, &inputs, &bad, &mut start()).is_err());
        let mut wrong_init = g;
        wrong_init.initial ^= 1;
        assert!(verify(wrong_init, &inputs, &proof, &mut start()).is_err());
        assert!(from_bytes(&[to_bytes(&proof), vec![0]].concat(), g, &inputs).is_err());
        let only_initial = vec![inputs.last().unwrap().clone()];
        let (boundary_proof, claims) = prove(g, &only_initial, &increments, &mut start()).unwrap();
        assert!(claims.is_empty());
        assert!(boundary_proof.rounds.is_empty());
        verify(g, &only_initial, &boundary_proof, &mut start()).unwrap();
        let mut false_initial = only_initial;
        false_initial[0].2 = false_initial[0].2.add(F::ONE);
        assert!(verify(g, &false_initial, &boundary_proof, &mut start()).is_err());
        println!("VIRTUAL_STATE original F256 input/output claims match independent prefix XOR; public initial value exact; modified claims/points/increments/initial rejected");
    }

    #[test]
    fn virtual_state_padding_is_zero_even_for_nonzero_committed_increment_padding() {
        let g = Geometry {
            log_t: 2,
            width: 5,
            column_vars: 3,
            initial: 17,
        };
        let inc = vec![0x81, 0x82, 0x84, 0x88];
        let mut p = vec![F::ONE; 3];
        p.extend(point(2, 73));
        let inputs = vec![(SegId::StateOut.code(), p, F::ZERO)];
        let start = || Transcript::new("virtual-state-padding");
        let (proof, claims) = prove(g, &inputs, &inc, &mut start()).unwrap();
        verify(g, &inputs, &proof, &mut start()).unwrap();
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].2, eval_words(&inc, &claims[0].1, 3));
        let mut bad = inputs;
        bad[0].2 = F::ONE;
        assert!(verify(g, &bad, &proof, &mut start()).is_err());
        println!("VIRTUAL_STATE unused virtual columns forced zero without assuming committed increment padding is zero");
    }

    #[test]
    fn virtual_state_segments_are_absent_from_g() {
        use crate::pcs::{
            build_g_direct_policy, mosaic_layout_for_policy, WitnessCommitments as P,
        };
        let (a, n) = (4, 2);
        let layout = marith::layout::Layout::new(a, 30, n);
        let mut rows = vec![vec![0u8; layout.total_cols() as usize]; 1 << n];
        let bits = |rows: &Vec<Vec<u8>>| {
            mspartan::WitnessBits::from_bits(rows, layout.total_cols() as usize)
        };
        let (ml, codes, _) =
            mosaic_layout_for_policy(a, n, &[], P::VirtualBytecodeShiftState).unwrap();
        assert!(codes.iter().all(|&c| !owns(c)));
        let (before, _) = build_g_direct_policy(
            &bits(&rows),
            a,
            n,
            vec![],
            &ml,
            P::VirtualBytecodeShiftState,
        )
        .unwrap();
        for id in [SegId::StateIn, SegId::StateOut] {
            let base = layout.col_base(id) as usize;
            for row in &mut rows {
                for col in 0..layout.alloc_width(id) as usize {
                    row[base + col] = 1;
                }
            }
            assert!(mosaic_layout_for_policy(
                a,
                n,
                &[(id.code(), 8)],
                P::VirtualBytecodeShiftState
            )
            .is_err());
        }
        let (after, _) = build_g_direct_policy(
            &bits(&rows),
            a,
            n,
            vec![],
            &ml,
            P::VirtualBytecodeShiftState,
        )
        .unwrap();
        assert_eq!(before, after);
        rows[0][layout.col_base(SegId::IncState) as usize] = 1;
        let (changed, _) = build_g_direct_policy(
            &bits(&rows),
            a,
            n,
            vec![],
            &ml,
            P::VirtualBytecodeShiftState,
        )
        .unwrap();
        assert_ne!(before, changed);
        println!("VIRTUAL_STATE StateIn/StateOut changes leave G identical; IncState remains the prechallenge committed source");
    }
}
