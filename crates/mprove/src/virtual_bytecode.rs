//! Consume uncommitted Pc/Fetch evaluations (Magnetar §4.4, §5.3, C3 step 6).
//!
//! Each incoming value is reduced at its ORIGINAL F256 point. The only
//! witness factor is the previously committed OHF; a Fetch lookup also
//! returns an evaluation of the ROM already committed by preprocessing.
//! There is no commitment, opening root, or transcript-selected replacement
//! for Pc or Fetch. Exact-one for OHF remains a separate Shout obligation.

use crate::wire::{put_field256, put_fields256, put_u32, SectionReader};
use mfield::{tower256::F256 as F, K};
use mhash::{dom, Transcript};
use msumcheck::{CFactor, SumcheckVerifier};
use std::sync::Arc;

pub type Claim = (u32, Vec<F>, F);
pub type RomClaim = (Vec<F>, F);

#[derive(Clone, Debug)]
pub struct Proof {
    pub rounds: Vec<Vec<F>>,
    pub ohf: F,
    /// One terminal for every incoming Fetch claim, in input order.
    pub rom: Vec<F>,
}

#[derive(Clone, Copy, Debug)]
pub struct Geometry {
    pub log_t: usize,
    pub a_rom: usize,
    pub pc_vars: usize,
    pub fetch_vars: usize,
    pub rom_vars: usize,
}

pub fn owns(code: u32) -> bool {
    code == marith::layout::SegId::Pc.code() || code == marith::layout::SegId::Fetch.code()
}

fn is_fetch(code: u32) -> bool {
    code == marith::layout::SegId::Fetch.code()
}

impl Geometry {
    fn check(self, claims: &[Claim]) -> Result<(), String> {
        if self.log_t > 24
            || !(1..=20).contains(&self.a_rom)
            || self.pc_vars > 5
            || self.fetch_vars > 10
            || (1usize << self.pc_vars) < self.a_rom
            || self.rom_vars < self.a_rom + self.fetch_vars
            || self.rom_vars > 36
        {
            return Err("virtual bytecode geometry".into());
        }
        if claims.is_empty() {
            return Err("virtual bytecode missing input claims".into());
        }
        for (code, point, _) in claims {
            if !owns(*code)
                || point.len()
                    != self.log_t
                        + if is_fetch(*code) {
                            self.fetch_vars
                        } else {
                            self.pc_vars
                        }
            {
                return Err("virtual bytecode input claim shape".into());
            }
        }
        Ok(())
    }
}

/// All consumer inputs are bound BEFORE independent batching coefficients.
/// Incoming points use native component order [column, cycle].
fn bind_inputs(g: Geometry, claims: &[Claim], ts: &mut Transcript) -> Vec<F> {
    let mut shape = vec![
        g.log_t as u64,
        g.a_rom as u64,
        g.pc_vars as u64,
        g.fetch_vars as u64,
        g.rom_vars as u64,
        claims.len() as u64,
    ];
    let mut values = Vec::new();
    for (code, pt, v) in claims {
        shape.extend_from_slice(&[*code as u64, pt.len() as u64]);
        values.extend_from_slice(pt);
        values.push(*v);
    }
    msumcheck::absorb_frame(
        ts,
        dom::SHOUT,
        b"virtual-bytecode-inputs-v1",
        &shape,
        0,
        &values,
    );
    (0..claims.len())
        .map(|_| ts.challenge_field256(dom::SHOUT))
        .collect()
}

/// Public MLE of address-bit column `c`, padded to the Pc allocation.
fn pc_lookup(g: Geometry, column: &[F], address: &[F]) -> F {
    let weights = mpoly::eq_table256(column);
    (0..g.a_rom).fold(F::ZERO, |v, bit| v.add(weights[bit].mul(address[bit])))
}

fn bool_point(x: usize, vars: usize) -> Vec<F> {
    (0..vars)
        .map(|i| F::from_k(K(((x >> i) & 1) as u128)))
        .collect()
}

fn terminal_claims(
    g: Geometry,
    claims: &[Claim],
    proof: &Proof,
    rho: &[F],
) -> Result<(Vec<Claim>, Vec<RomClaim>), String> {
    let mut point = rho[g.a_rom..].to_vec(); // OHF native [cycle, address]
    point.extend_from_slice(&rho[..g.a_rom]);
    let ohf = vec![(crate::memstages::AUX_OHF, point, proof.ohf)];
    let mut ri = 0;
    let mut rom = Vec::new();
    for (code, pt, _) in claims {
        if is_fetch(*code) {
            let mut p = rho[..g.a_rom].to_vec(); // ROM native [address, column]
            p.extend_from_slice(&pt[..g.fetch_vars]);
            p.resize(g.rom_vars, F::ZERO); // preprocessing padding is fixed to zero
            rom.push((
                p,
                *proof
                    .rom
                    .get(ri)
                    .ok_or("virtual bytecode ROM terminal count")?,
            ));
            ri += 1;
        }
    }
    if ri != proof.rom.len() {
        return Err("virtual bytecode extra ROM terminals".into());
    }
    Ok((ohf, rom))
}

pub fn prove(
    g: Geometry,
    claims: &[Claim],
    ohf_support: &[u64],
    rom_bits: &[u8],
    ts: &mut Transcript,
) -> Result<(Proof, Vec<Claim>, Vec<RomClaim>), String> {
    g.check(claims)?;
    if rom_bits.len()
        != 1usize
            .checked_shl(g.rom_vars as u32)
            .ok_or("ROM dimension")?
        || rom_bits.iter().any(|&b| b > 1)
    {
        return Err("virtual bytecode ROM table shape".into());
    }
    let alpha = bind_inputs(g, claims, ts);
    // Transpose sparse support from native [cycle,address] to the sumcheck's
    // [address,cycle]. This never creates a dense cells-by-cycles table.
    let mask = (1u64 << g.log_t) - 1;
    let mut sup = Vec::with_capacity(ohf_support.len());
    for &i in ohf_support {
        if i >= 1u64 << (g.log_t + g.a_rom) {
            return Err("OHF support range".into());
        }
        sup.push(((i >> g.log_t) | ((i & mask) << g.a_rom), F::ONE));
    }
    sup.sort_unstable_by_key(|x| x.0);
    if sup.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err("OHF duplicate support".into());
    }
    let ohf = CFactor::sparse8s(Arc::new(sup), (0..g.a_rom + g.log_t).collect());
    let mut products = Vec::with_capacity(claims.len());
    for ((code, pt, _), &a) in claims.iter().zip(&alpha) {
        let cv = if is_fetch(*code) {
            g.fetch_vars
        } else {
            g.pc_vars
        };
        let eq = mpoly::eq_table256(&pt[cv..])
            .into_iter()
            .map(|x| a.mul(x))
            .collect();
        let column = &pt[..cv];
        let cw = mpoly::eq_table256(column);
        let lookup: Vec<F> = (0..1usize << g.a_rom)
            .map(|m| {
                if is_fetch(*code) {
                    cw.iter().enumerate().fold(F::ZERO, |s, (b, &w)| {
                        if rom_bits[m + (b << g.a_rom)] == 1 {
                            s.add(w)
                        } else {
                            s
                        }
                    })
                } else {
                    pc_lookup(g, column, &bool_point(m, g.a_rom))
                }
            })
            .collect();
        products.push(vec![
            CFactor::Tab {
                src: Arc::new(eq),
                pos: (g.a_rom..g.a_rom + g.log_t).collect(),
            },
            ohf.clone(),
            CFactor::Tab {
                src: Arc::new(lookup),
                pos: (0..g.a_rom).collect(),
            },
        ]);
    }
    let mut rec = crate::memstages::RecordingBridge {
        ts,
        chal: Vec::new(),
        dom: dom::SHOUT,
    };
    let (rounds, finals) = msumcheck::prove_compact(
        products,
        g.a_rom + g.log_t,
        &mut rec,
        dom::SHOUT,
        msumcheck::engine_threads(),
    )
    .map_err(|e| format!("virtual bytecode prove: {e}"))?;
    let proof = Proof {
        rounds,
        ohf: finals[0][1],
        rom: claims
            .iter()
            .zip(&finals)
            .filter(|((code, _, _), _)| is_fetch(*code))
            .map(|(_, f)| f[2])
            .collect(),
    };
    let result = terminal_claims(g, claims, &proof, &rec.chal)?;
    // Bind terminals before any subsequent subprotocol challenge.
    bind_terminals(&proof, rec.ts);
    Ok((proof, result.0, result.1))
}

fn bind_terminals(proof: &Proof, ts: &mut Transcript) {
    let mut v = vec![proof.ohf];
    v.extend_from_slice(&proof.rom);
    msumcheck::absorb_frame(
        ts,
        dom::SHOUT,
        b"virtual-bytecode-terminals-v1",
        &[proof.rounds.len() as u64],
        0,
        &v,
    );
}

pub fn verify(
    g: Geometry,
    claims: &[Claim],
    proof: &Proof,
    ts: &mut Transcript,
) -> Result<(Vec<Claim>, Vec<RomClaim>), String> {
    g.check(claims)?;
    if proof.rounds.len() != g.a_rom + g.log_t
        || proof.rom.len() != claims.iter().filter(|c| is_fetch(c.0)).count()
    {
        return Err("virtual bytecode proof shape".into());
    }
    let alpha = bind_inputs(g, claims, ts);
    let total = claims
        .iter()
        .zip(&alpha)
        .fold(F::ZERO, |s, ((_, _, v), &a)| s.add(v.mul(a)));
    let mut sc = SumcheckVerifier::new(total, proof.rounds.len());
    for round in &proof.rounds {
        sc.round(ts, dom::SHOUT, round, 2)
            .map_err(|e| format!("virtual bytecode round: {e}"))?;
    }
    let rho = &sc.challenges;
    let mut ri = 0;
    let end = claims
        .iter()
        .zip(&alpha)
        .fold(F::ZERO, |s, ((code, pt, _), &a)| {
            let cv = if is_fetch(*code) {
                g.fetch_vars
            } else {
                g.pc_vars
            };
            let lookup = if is_fetch(*code) {
                let v = proof.rom[ri];
                ri += 1;
                v
            } else {
                pc_lookup(g, &pt[..cv], &rho[..g.a_rom])
            };
            s.add(
                a.mul(mpoly::eq_points256(&pt[cv..], &rho[g.a_rom..]))
                    .mul(proof.ohf)
                    .mul(lookup),
            )
        });
    sc.final_check(end)
        .map_err(|e| format!("virtual bytecode terminal: {e}"))?;
    let result = terminal_claims(g, claims, proof, rho)?;
    bind_terminals(proof, ts);
    Ok(result)
}

pub fn to_bytes(p: &Proof) -> Vec<u8> {
    let mut b = Vec::new();
    put_u32(&mut b, p.rounds.len() as u32);
    for r in &p.rounds {
        put_fields256(&mut b, r);
    }
    put_field256(&mut b, p.ohf);
    put_u32(&mut b, p.rom.len() as u32);
    put_fields256(&mut b, &p.rom);
    b
}

pub fn from_bytes(b: &[u8], g: Geometry, inputs: &[Claim]) -> Result<Proof, String> {
    g.check(inputs)?;
    let mut r = SectionReader::new(b);
    let nr = r.u32().map_err(|e| e.to_string())? as usize;
    if nr != g.a_rom + g.log_t {
        return Err("virtual bytecode wire rounds".into());
    }
    let rounds = (0..nr)
        .map(|_| r.fields256(3).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    let ohf = r.field256().map_err(|e| e.to_string())?;
    let nf = r.u32().map_err(|e| e.to_string())? as usize;
    if nf != inputs.iter().filter(|c| is_fetch(c.0)).count() {
        return Err("virtual bytecode wire terminals".into());
    }
    let rom = r.fields256(nf).map_err(|e| e.to_string())?;
    if !r.done() {
        return Err("virtual bytecode trailing bytes".into());
    }
    Ok(Proof { rounds, ohf, rom })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Independent Boolean-cube oracle: does not use consumer lookup/fold code.
    fn oracle(table: &[u8], p: &[F]) -> F {
        assert_eq!(table.len(), 1usize << p.len());
        table
            .iter()
            .enumerate()
            .filter(|(_, b)| **b == 1)
            .fold(F::ZERO, |s, (i, _)| {
                let w = p.iter().enumerate().fold(F::ONE, |w, (k, &r)| {
                    w.mul(if (i >> k) & 1 == 1 { r } else { F::ONE.add(r) })
                });
                s.add(w)
            })
    }

    fn point(n: usize, seed: usize) -> Vec<F> {
        (0..n)
            .map(|i| F {
                lo: K((3 + seed + i * 13) as u128),
                hi: K((7 + seed * 3 + i * 17) as u128),
            })
            .collect()
    }

    #[test]
    fn original_f256_evaluations_reduce_to_ohf_and_rom() {
        let g = Geometry {
            log_t: 2,
            a_rom: 3,
            pc_vars: 2,
            fetch_vars: 3,
            rom_vars: 13,
        };
        let addresses = [1usize, 5, 2, 7];
        let mut rom = vec![0u8; 1 << g.rom_vars];
        for c in 0..8 {
            for m in 0..8 {
                rom[m + (c << 3)] = ((m * 7 + c * 11 + (m ^ c)) % 5 == 0) as u8;
            }
        }
        let mut pc = vec![0u8; 16];
        let mut fetch = vec![0u8; 32];
        let mut ohf = vec![0u8; 32];
        let support: Vec<u64> = addresses
            .iter()
            .enumerate()
            .map(|(j, &m)| (j | (m << 2)) as u64)
            .collect();
        for (j, &m) in addresses.iter().enumerate() {
            ohf[j | (m << 2)] = 1;
            for c in 0..3 {
                pc[c + (j << 2)] = ((m >> c) & 1) as u8;
            }
            for c in 0..8 {
                fetch[c + (j << 3)] = rom[m + (c << 3)];
            }
        }
        let mut claims = Vec::new();
        for (code, tab, p) in [
            (marith::layout::SegId::Pc.code(), &pc, point(4, 0)),
            (marith::layout::SegId::Fetch.code(), &fetch, point(5, 1)),
            (
                marith::layout::SegId::Fetch.code(),
                &fetch,
                [bool_point(6, 3), point(2, 4)].concat(),
            ),
            // Allocated Pc padding is a real zero constraint.
            (
                marith::layout::SegId::Pc.code(),
                &pc,
                [bool_point(3, 2), point(2, 2)].concat(),
            ),
        ] {
            let value = oracle(tab, &p);
            claims.push((code, p, value));
        }
        assert_eq!(claims[3].2, F::ZERO);
        let start = || {
            let mut t = Transcript::new("virtual-bytecode-oracle");
            t.absorb_bytes(dom::PCS, &[42; 32]);
            t
        };
        let mut tp = start();
        let (proof, base, rc) = prove(g, &claims, &support, &rom, &mut tp).unwrap();
        let proof = from_bytes(&to_bytes(&proof), g, &claims).unwrap();
        let mut tv = start();
        let (vb, vr) = verify(g, &claims, &proof, &mut tv).unwrap();
        assert_eq!(base, vb);
        assert_eq!(rc, vr);
        assert_eq!(
            tp.challenge_field256(dom::PCS),
            tv.challenge_field256(dom::PCS)
        );
        for (_, p, v) in &vb {
            assert_eq!(oracle(&ohf, p), *v);
        }
        for (p, v) in &vr {
            assert_eq!(oracle(&rom, p), *v);
        }
        assert!(vb.iter().all(|c| !owns(c.0)));
        assert!(vb
            .iter()
            .any(|(_, p, v)| v.hi != K::ZERO || p.iter().any(|r| r.hi != K::ZERO)));
        for i in 0..claims.len() {
            let mut bad = claims.clone();
            bad[i].2 = bad[i].2.add(F {
                lo: K::ZERO,
                hi: K::ONE,
            });
            assert!(
                verify(g, &bad, &proof, &mut start()).is_err(),
                "modified incoming value {i}"
            );
            let mut bad = claims.clone();
            bad[i].1[0] = bad[i].1[0].add(F {
                lo: K::ZERO,
                hi: K::ONE,
            });
            assert!(
                verify(g, &bad, &proof, &mut start()).is_err(),
                "modified incoming high coordinate {i}"
            );
        }
        let mut bad = proof.clone();
        bad.ohf = bad.ohf.add(F::ONE);
        assert!(verify(g, &claims, &bad, &mut start()).is_err());
        for i in 0..proof.rom.len() {
            let mut bad = proof.clone();
            bad.rom[i] = bad.rom[i].add(F::ONE);
            assert!(verify(g, &claims, &bad, &mut start()).is_err());
        }
        let mut bad = proof.clone();
        bad.rounds[0][0] = bad.rounds[0][0].add(F::ONE);
        assert!(verify(g, &claims, &bad, &mut start()).is_err());
        let mut stale = start();
        stale.absorb_bytes(dom::PCS, &[43; 32]);
        assert!(verify(g, &claims, &proof, &mut stale).is_err());
        assert!(from_bytes(&[to_bytes(&proof), vec![0]].concat(), g, &claims).is_err());
        println!("VIRTUAL_BYTECODE original F256 inputs consumed; OHF/ROM oracle agrees; modified values/points/terminals/prefix rejected");
    }

    #[test]
    fn virtual_bytecode_bits_are_absent_from_commitment() {
        use crate::pcs::{
            build_g_direct_policy, mosaic_layout_for_policy, WitnessCommitments as P,
        };
        let a = 3;
        let n = 2;
        let layout = marith::layout::Layout::new(a, 30, n);
        let mut rows = vec![vec![0u8; layout.total_cols() as usize]; 1 << n];
        let bits =
            |r: &Vec<Vec<u8>>| mspartan::WitnessBits::from_bits(r, layout.total_cols() as usize);
        let (ml, codes, _) = mosaic_layout_for_policy(a, n, &[], P::VirtualBytecode).unwrap();
        assert!(codes.iter().all(|&c| !owns(c)));
        for id in [marith::layout::SegId::Pc, marith::layout::SegId::Fetch] {
            assert!(mosaic_layout_for_policy(a, n, &[(id.code(), 8)], P::VirtualBytecode).is_err());
            let lens: Vec<usize> = (0..codes.len()).map(|i| ml.log_len(i)).collect();
            let claim = mpoly::VirtualClaim {
                poly: mpoly::PolyId::Segment(id.code()),
                point: point(
                    n as usize
                        + if id == marith::layout::SegId::Pc {
                            2
                        } else {
                            8
                        },
                    0,
                ),
                value: F::ZERO,
            };
            assert!(
                crate::pcs::vs_claims_to_components(&codes, &lens, n, &[claim]).is_err(),
                "excluded claims require the consumer; PCS must not silently drop them"
            );
        }
        let (before, _) =
            build_g_direct_policy(&bits(&rows), a, n, vec![], &ml, P::VirtualBytecode).unwrap();
        for seg in [marith::layout::SegId::Pc, marith::layout::SegId::Fetch] {
            let spec = layout.segs.iter().find(|s| s.id == seg).unwrap();
            for row in &mut rows {
                for col in spec.base..spec.base + spec.alloc as u64 {
                    row[col as usize] ^= 1;
                }
            }
        }
        let (after, _) =
            build_g_direct_policy(&bits(&rows), a, n, vec![], &ml, P::VirtualBytecode).unwrap();
        assert_eq!(before, after, "no virtual bytecode bit may affect G");
        rows[0][layout.col_base(marith::layout::SegId::Alu) as usize] ^= 1;
        let (changed, _) =
            build_g_direct_policy(&bits(&rows), a, n, vec![], &ml, P::VirtualBytecode).unwrap();
        assert_ne!(before, changed, "direct constraints still committed");
        println!(
            "VIRTUAL_BYTECODE Pc/Fetch changes leave G identical; direct Alu change changes G"
        );
    }
}
