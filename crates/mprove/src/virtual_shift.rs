//! Original-point BinaryRouter consumer for the uncommitted ShiftOut segment.
//!
//! Source is the existing direct Alu.A slice, not a newly committed copy.
//! s2's amux0 binds A to Rs1v on every non-AUIPC row; AUIPC has no shift
//! selector. The selectors reduce to Fetch evaluations and then to Shout.
//! All messages and input/output claims use the shared full F256 field.
use crate::virtual_bytecode::Claim;
use crate::wire::{put_field256, put_fields256, put_u32, SectionReader};
use marith::layout::SegId;
use mfield::{tower256::F256 as F, K};
use mhash::{dom, Transcript};
use msumcheck::{BitTab, CFactor, SumcheckVerifier};
use std::sync::Arc;

#[derive(Clone, Copy, Debug)]
pub struct Geometry {
    pub log_t: usize,
    pub a_rom: usize,
    /// First Alu subcube contains A in its low64 columns.
    pub source_column_vars: usize,
    pub fetch_column_vars: usize,
}

#[derive(Clone, Debug)]
pub struct Proof {
    pub rounds: Vec<Vec<F>>,
    pub source: F,
    pub lo_lanes: Vec<F>,
    pub hi_lanes: Vec<F>,
}

pub fn owns(code: u32) -> bool {
    code == SegId::ShiftOut.code()
}

impl Geometry {
    fn check(self, inputs: &[Claim]) -> Result<(), String> {
        if self.log_t > 24
            || !(1..=20).contains(&self.a_rom)
            || !(6..=12).contains(&self.source_column_vars)
            || !(8..=10).contains(&self.fetch_column_vars)
            || inputs.is_empty()
            || inputs
                .iter()
                .any(|(c, p, _)| !owns(*c) || p.len() != 6 + self.log_t)
        {
            return Err("virtual shift input geometry".into());
        }
        Ok(())
    }
}

fn bind_inputs(g: Geometry, inputs: &[Claim], ts: &mut Transcript) -> Vec<F> {
    let mut v = Vec::new();
    for (_, p, y) in inputs {
        v.extend_from_slice(p);
        v.push(*y);
    }
    msumcheck::absorb_frame(
        ts,
        dom::ROUTER,
        b"virtual-shift-inputs-v1",
        &[
            g.log_t as u64,
            g.a_rom as u64,
            g.source_column_vars as u64,
            g.fetch_column_vars as u64,
            inputs.len() as u64,
            SegId::ShiftOut.code() as u64,
        ],
        0,
        &v,
    );
    (0..inputs.len())
        .map(|_| ts.challenge_field256(dom::ROUTER))
        .collect()
}

fn bind_terminals(proof: &Proof, ts: &mut Transcript) {
    let mut v = vec![proof.source];
    v.extend_from_slice(&proof.lo_lanes);
    v.extend_from_slice(&proof.hi_lanes);
    msumcheck::absorb_frame(
        ts,
        dom::ROUTER,
        b"virtual-shift-terminals-v1",
        &[proof.rounds.len() as u64],
        0,
        &v,
    );
}

/// Fixed routing tensor, with the six output coordinates already restricted
/// to the ORIGINAL incoming point. Variable order lo4,hi4,source6.
fn routing_table(output: &[F]) -> Vec<F> {
    let eqo = mpoly::eq_table256(output);
    let mut r = vec![F::ZERO; 1 << 14];
    for kind in 1..=4 {
        for amount in 0..64 {
            let (lo, hi) = crate::memwire_stages::lanes_pub(kind, amount);
            for o in 0..64 {
                let u = crate::memwire_stages::route_pub(kind, amount, o);
                if u < 64 {
                    let i = lo | (hi << 4) | (u << 8);
                    r[i] = r[i].add(eqo[o]);
                }
            }
        }
    }
    r
}

/// Verifier evaluation of the public tensor; constant machine-width work.
fn routing_eval(output: &[F], rho: &[F]) -> F {
    let (lo, hi, u, o) = (
        mpoly::eq_table256(&rho[..4]),
        mpoly::eq_table256(&rho[4..8]),
        mpoly::eq_table256(&rho[8..14]),
        mpoly::eq_table256(output),
    );
    let mut sum = F::ZERO;
    for kind in 1..=4 {
        for amount in 0..64 {
            let (l, h) = crate::memwire_stages::lanes_pub(kind, amount);
            let w = lo[l].mul(hi[h]);
            for b in 0..64 {
                let source = crate::memwire_stages::route_pub(kind, amount, b);
                if source < 64 {
                    sum = sum.add(w.mul(u[source]).mul(o[b]));
                }
            }
        }
    }
    sum
}

fn bool_point(x: usize, vars: usize) -> Vec<F> {
    (0..vars)
        .map(|i| F::from_k(K(((x >> i) & 1) as u128)))
        .collect()
}

fn terminal_claims(g: Geometry, proof: &Proof, rho: &[F]) -> Vec<Claim> {
    let row = &rho[14..];
    let mut source = rho[8..14].to_vec();
    source.resize(g.source_column_vars, F::ZERO);
    source.extend_from_slice(row);
    let mut out = vec![(SegId::Alu.code(), source, proof.source)];
    let ofs = marith::visa::FetchOfs::new(g.a_rom as u32);
    for (base, lanes) in [(ofs.hlo, &proof.lo_lanes), (ofs.hhi, &proof.hi_lanes)] {
        for (i, &v) in lanes.iter().enumerate() {
            let mut p = bool_point(base as usize + i, g.fetch_column_vars);
            p.extend_from_slice(row);
            out.push((SegId::Fetch.code(), p, v));
        }
    }
    out
}

pub fn prove(
    g: Geometry,
    inputs: &[Claim],
    source_words: &[u64],
    lanes: &[(u16, u16)],
    ts: &mut Transcript,
) -> Result<(Proof, Vec<Claim>), String> {
    g.check(inputs)?;
    let t = 1usize << g.log_t;
    if source_words.len() != t || lanes.len() != t {
        return Err("virtual shift witness shape".into());
    }
    let alpha = bind_inputs(g, inputs, ts);
    let mut x = BitTab::zeroed(64 * t);
    let (mut lo, mut hi, mut hint) = (Vec::new(), Vec::new(), Vec::new());
    for j in 0..t {
        let (l, h) = lanes[j];
        if (l == 0) != (h == 0) || l.count_ones() > 1 || h.count_ones() > 1 {
            return Err("virtual shift selector is neither zero nor one-hot".into());
        }
        for b in 0..64 {
            if (source_words[j] >> b) & 1 == 1 {
                x.set_bit(b + (j << 6));
            }
        }
        if l != 0 {
            let (lb, hb) = (l.trailing_zeros() as usize, h.trailing_zeros() as usize);
            lo.push((lb | (j << 4)) as u64);
            hi.push((hb | (j << 4)) as u64);
            hint.push((lb | (hb << 4) | (j << 8)) as u64);
        }
    }
    let lo = CFactor::sparse8(lo, (0..4).chain(14..14 + g.log_t).collect());
    let hi = CFactor::sparse8(hi, (4..8).chain(14..14 + g.log_t).collect());
    let x = CFactor::tab8p(Arc::new(x), (8..14).chain(14..14 + g.log_t).collect());
    let driver = CFactor::sparse8(hint, (0..8).chain(14..14 + g.log_t).collect());
    let mut products = Vec::new();
    for ((_, p, _), &a) in inputs.iter().zip(&alpha) {
        products.push(vec![
            CFactor::Tab {
                src: Arc::new(
                    mpoly::eq_table256(&p[6..])
                        .into_iter()
                        .map(|e| a.mul(e))
                        .collect(),
                ),
                pos: (14..14 + g.log_t).collect(),
            },
            x.clone(),
            lo.clone(),
            hi.clone(),
            CFactor::Tab {
                src: Arc::new(routing_table(&p[..6])),
                pos: (0..14).collect(),
            },
        ]);
    }
    let drivers = vec![Some(driver); inputs.len()];
    let mut rec = crate::memstages::RecordingBridge {
        ts,
        chal: Vec::new(),
        dom: dom::ROUTER,
    };
    let (rounds, finals) = msumcheck::prove_compact_hinted(
        products,
        &drivers,
        14 + g.log_t,
        &mut rec,
        dom::ROUTER,
        msumcheck::engine_threads(),
    )
    .map_err(|e| format!("virtual shift prove: {e}"))?;
    let eqj = mpoly::eq_table256(&rec.chal[14..]);
    let lane_values = |high: bool| {
        (0..16)
            .map(|b| {
                (0..t).fold(F::ZERO, |s, j| {
                    let v = if high { lanes[j].1 } else { lanes[j].0 };
                    if (v >> b) & 1 == 1 {
                        s.add(eqj[j])
                    } else {
                        s
                    }
                })
            })
            .collect()
    };
    let proof = Proof {
        rounds,
        source: finals[0][1],
        lo_lanes: lane_values(false),
        hi_lanes: lane_values(true),
    };
    let claims = terminal_claims(g, &proof, &rec.chal);
    bind_terminals(&proof, rec.ts);
    Ok((proof, claims))
}

pub fn verify(
    g: Geometry,
    inputs: &[Claim],
    proof: &Proof,
    ts: &mut Transcript,
) -> Result<Vec<Claim>, String> {
    g.check(inputs)?;
    if proof.rounds.len() != 14 + g.log_t
        || proof.lo_lanes.len() != 16
        || proof.hi_lanes.len() != 16
    {
        return Err("virtual shift proof shape".into());
    }
    let alpha = bind_inputs(g, inputs, ts);
    let total = inputs
        .iter()
        .zip(&alpha)
        .fold(F::ZERO, |s, ((_, _, y), a)| s.add(y.mul(*a)));
    let mut check = SumcheckVerifier::new(total, 14 + g.log_t);
    for (i, r) in proof.rounds.iter().enumerate() {
        check
            .round(ts, dom::ROUTER, r, if i < 14 { 2 } else { 4 })
            .map_err(|e| format!("virtual shift round: {e}"))?;
    }
    let rho = &check.challenges;
    let lo = mpoly::eq_table256(&rho[..4])
        .iter()
        .zip(&proof.lo_lanes)
        .fold(F::ZERO, |s, (a, b)| s.add(a.mul(*b)));
    let hi = mpoly::eq_table256(&rho[4..8])
        .iter()
        .zip(&proof.hi_lanes)
        .fold(F::ZERO, |s, (a, b)| s.add(a.mul(*b)));
    let batch = inputs
        .iter()
        .zip(&alpha)
        .fold(F::ZERO, |s, ((_, p, _), a)| {
            s.add(
                a.mul(mpoly::eq_points256(&p[6..], &rho[14..]))
                    .mul(routing_eval(&p[..6], rho)),
            )
        });
    check
        .final_check(batch.mul(proof.source).mul(lo).mul(hi))
        .map_err(|e| format!("virtual shift terminal: {e}"))?;
    let claims = terminal_claims(g, proof, rho);
    bind_terminals(proof, ts);
    Ok(claims)
}

pub fn to_bytes(proof: &Proof) -> Vec<u8> {
    let mut b = Vec::new();
    put_u32(&mut b, proof.rounds.len() as u32);
    for round in &proof.rounds {
        put_fields256(&mut b, round);
    }
    put_field256(&mut b, proof.source);
    put_fields256(&mut b, &proof.lo_lanes);
    put_fields256(&mut b, &proof.hi_lanes);
    b
}

pub fn from_bytes(bytes: &[u8], g: Geometry, inputs: &[Claim]) -> Result<Proof, String> {
    g.check(inputs)?;
    let mut r = SectionReader::new(bytes);
    let nr = r.u32().map_err(|e| e.to_string())? as usize;
    if nr != 14 + g.log_t {
        return Err("virtual shift wire rounds".into());
    }
    let rounds = (0..nr)
        .map(|i| {
            r.fields256(if i < 14 { 3 } else { 5 })
                .map_err(|e| e.to_string())
        })
        .collect::<Result<_, _>>()?;
    let source = r.field256().map_err(|e| e.to_string())?;
    let lo_lanes = r.fields256(16).map_err(|e| e.to_string())?;
    let hi_lanes = r.fields256(16).map_err(|e| e.to_string())?;
    if !r.done() {
        return Err("virtual shift trailing bytes".into());
    }
    Ok(Proof {
        rounds,
        source,
        lo_lanes,
        hi_lanes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn high_point(n: usize, seed: usize) -> Vec<F> {
        let mut ts = Transcript::new("virtual-shift-independent-oracle");
        ts.absorb_u32(dom::ROUTER, seed as u32);
        (0..n).map(|_| ts.challenge_field256(dom::ROUTER)).collect()
    }

    // Direct bit MLE, independent of the routing-table/compact prover.
    fn eval_words(words: &[u64], p: &[F]) -> F {
        let eqc = mpoly::eq_table256(&p[..6]);
        let eqj = mpoly::eq_table256(&p[6..]);
        words.iter().enumerate().fold(F::ZERO, |s, (j, &word)| {
            let bit_value = (0..64).fold(F::ZERO, |v, b| {
                if (word >> b) & 1 == 1 {
                    v.add(eqc[b])
                } else {
                    v
                }
            });
            s.add(eqj[j].mul(bit_value))
        })
    }

    #[test]
    fn virtual_shift_original_points_match_independent_rv64_bit_operations() {
        let g = Geometry {
            log_t: 9,
            a_rom: 6,
            source_column_vars: 7,
            fetch_column_vars: 8,
        };
        let t = 1 << g.log_t;
        let source: Vec<u64> = (0..t)
            .map(|j| 0x93a5_b71d_c2e4_f608u64.wrapping_mul(2 * j as u64 + 1))
            .collect();
        let mut lanes = vec![(0, 0); t];
        let mut expected = vec![0u64; t];
        // Every routing kind/amount, plus rows with no routing and nonzero A.
        // These expected values use Rust's bit operations, not route_pub.
        for j in 0..256 {
            let kind = j / 64 + 1;
            let amount = j % 64;
            let (l, h) = crate::memwire_stages::lanes_pub(kind, amount);
            lanes[j] = (1 << l, 1 << h);
            expected[j] = match kind {
                1 => source[j] << amount,
                2 => source[j] >> amount,
                3 => ((source[j] as i64) >> amount) as u64,
                _ if amount >= 32 => 0,
                _ => (((source[j] as u32) >> amount) as i32 as i64) as u64,
            };
        }
        let p = high_point(6 + g.log_t, 0);
        let mut unit = bool_point(63, 6);
        unit.extend_from_slice(&high_point(g.log_t, 1));
        let inputs = vec![
            (SegId::ShiftOut.code(), p.clone(), eval_words(&expected, &p)),
            (
                SegId::ShiftOut.code(),
                unit.clone(),
                eval_words(&expected, &unit),
            ),
        ];
        let start = || {
            let mut ts = Transcript::new("virtual-shift-consumer");
            ts.absorb_bytes(dom::PCS, &[71; 32]);
            ts
        };
        let mut tp = start();
        let (proof, claims) = prove(g, &inputs, &source, &lanes, &mut tp).unwrap();
        let proof = from_bytes(&to_bytes(&proof), g, &inputs).unwrap();
        let mut tv = start();
        let verified = verify(g, &inputs, &proof, &mut tv).unwrap();
        assert_eq!(claims, verified);
        assert_eq!(
            tp.challenge_field256(dom::PCS),
            tv.challenge_field256(dom::PCS)
        );
        assert_eq!(verified.len(), 33);
        assert_eq!(verified[0].0, SegId::Alu.code());
        assert_eq!(verified[0].1[6], F::ZERO);
        let source_point: Vec<F> = verified[0].1[..6]
            .iter()
            .chain(&verified[0].1[7..])
            .copied()
            .collect();
        assert_eq!(verified[0].2, eval_words(&source, &source_point));
        let row = &verified[0].1[g.source_column_vars..];
        let eqj = mpoly::eq_table256(row);
        let ofs = marith::visa::FetchOfs::new(g.a_rom as u32);
        for (index, (code, p, v)) in verified[1..].iter().enumerate() {
            assert_eq!(*code, SegId::Fetch.code());
            assert_eq!(&p[g.fetch_column_vars..], row);
            let lane = index % 16;
            let high = index >= 16;
            let column = if high { ofs.hhi } else { ofs.hlo } as usize + lane;
            assert_eq!(
                &p[..g.fetch_column_vars],
                bool_point(column, g.fetch_column_vars)
            );
            let expected = (0..t).fold(F::ZERO, |s, j| {
                if ((if high { lanes[j].1 } else { lanes[j].0 }) >> lane) & 1 == 1 {
                    s.add(eqj[j])
                } else {
                    s
                }
            });
            assert_eq!(*v, expected);
        }
        for i in 0..inputs.len() {
            let mut bad = inputs.clone();
            bad[i].2 = bad[i].2.add(F {
                lo: K::ZERO,
                hi: K::ONE,
            });
            assert!(verify(g, &bad, &proof, &mut start()).is_err());
            let mut bad = inputs.clone();
            bad[i].1[6] = bad[i].1[6].add(F {
                lo: K::ZERO,
                hi: K::ONE,
            });
            assert!(verify(g, &bad, &proof, &mut start()).is_err());
        }
        let mut bad = proof.clone();
        bad.source = bad.source.add(F {
            lo: K::ZERO,
            hi: K::ONE,
        });
        assert!(verify(g, &inputs, &bad, &mut start()).is_err());
        for high in [false, true] {
            let mut bad = proof.clone();
            if high {
                bad.hi_lanes[5] = bad.hi_lanes[5].add(F::ONE)
            } else {
                bad.lo_lanes[5] = bad.lo_lanes[5].add(F::ONE)
            }
            assert!(verify(g, &inputs, &bad, &mut start()).is_err());
        }
        let mut stale = start();
        stale.absorb_bytes(dom::PCS, &[72; 32]);
        assert!(verify(g, &inputs, &proof, &mut stale).is_err());
        assert!(from_bytes(&[to_bytes(&proof), vec![0]].concat(), g, &inputs).is_err());
        println!("VIRTUAL_SHIFT all256 routings and zero-selector rows match independent word operations; original F256 inputs consumed; modified claims and terminals rejected");
    }

    #[test]
    fn virtual_shift_zero_selector_still_consumes_the_zero_constraint() {
        let g = Geometry {
            log_t: 2,
            a_rom: 3,
            source_column_vars: 7,
            fetch_column_vars: 8,
        };
        let p = high_point(8, 19);
        let inputs = vec![(SegId::ShiftOut.code(), p, F::ZERO)];
        let mut tp = Transcript::new("zero-selector");
        let (proof, _) = prove(g, &inputs, &[u64::MAX; 4], &[(0, 0); 4], &mut tp).unwrap();
        verify(g, &inputs, &proof, &mut Transcript::new("zero-selector")).unwrap();
        let mut bad = inputs;
        bad[0].2 = F::ONE;
        assert!(verify(g, &bad, &proof, &mut Transcript::new("zero-selector")).is_err());
        println!(
            "VIRTUAL_SHIFT zero-selector positive proof accepted; nonzero output claim rejected"
        );
    }

    #[test]
    fn virtual_shift_is_absent_from_g_and_uses_the_existing_direct_source() {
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
            mosaic_layout_for_policy(a, n, &[], P::VirtualBytecodeAndShift).unwrap();
        assert!(codes
            .iter()
            .all(|&c| !owns(c) && !crate::virtual_bytecode::owns(c)));
        let (before, _) =
            build_g_direct_policy(&bits(&rows), a, n, vec![], &ml, P::VirtualBytecodeAndShift)
                .unwrap();
        let shift = layout.col_base(SegId::ShiftOut) as usize;
        for row in &mut rows {
            for i in 0..64 {
                row[shift + i] = 1;
            }
        }
        let (after, _) =
            build_g_direct_policy(&bits(&rows), a, n, vec![], &ml, P::VirtualBytecodeAndShift)
                .unwrap();
        assert_eq!(before, after);
        assert!(mosaic_layout_for_policy(
            a,
            n,
            &[(SegId::ShiftOut.code(), 8)],
            P::VirtualBytecodeAndShift
        )
        .is_err());
        let alu = layout
            .seg_subcubes()
            .into_iter()
            .find(|s| s.id == Some(SegId::Alu))
            .unwrap();
        assert_eq!(alu.start, layout.col_base(SegId::Alu));
        assert!(alu.log_len >= 6);
        rows[0][alu.start as usize] = 1;
        let (changed, _) =
            build_g_direct_policy(&bits(&rows), a, n, vec![], &ml, P::VirtualBytecodeAndShift)
                .unwrap();
        assert_ne!(before, changed);
        println!("VIRTUAL_SHIFT ShiftOut changes leave G identical; existing Alu.A source remains committed without a new copy");
    }
}
