//! Original-point RAM byte-address consumer. High27 bits are the committed
//! word-address chunks shifted by three; low3 bits are LowBits*store_en.
//! The two allocated padding bits are zero. Exact-one of the chunks remains
//! the BinaryTwist obligation. No address copy or additional root is used.
use crate::virtual_bytecode::Claim;
use crate::wire::{put_field256, put_fields256, put_u32, SectionReader};
use marith::layout::{Layout, SegId};
use mfield::{tower256::F256 as F, K};
use mhash::{dom, Transcript};
use msumcheck::{BitTab, CFactor, SumcheckVerifier};
use std::sync::Arc;

#[derive(Clone, Copy, Debug)]
pub struct Geometry {
    pub log_t: usize,
    pub a_rom: u32,
}
#[derive(Clone, Debug)]
pub struct Proof {
    pub rounds: Vec<Vec<F>>,
    pub components: Vec<F>,
    pub store: F,
    pub low: Vec<F>,
}
pub fn owns(code: u32) -> bool {
    code == SegId::RamWa.code()
}
fn width() -> usize {
    crate::memwire::RAM_A / crate::memwire::RAM_D
}
impl Geometry {
    fn check(self, inputs: &[Claim]) -> Result<(), String> {
        if self.log_t > 24
            || !(1..=20).contains(&self.a_rom)
            || crate::memwire::RAM_A + 3 > 30
            || inputs.is_empty()
            || inputs
                .iter()
                .any(|(c, p, _)| !owns(*c) || p.len() != 5 + self.log_t)
        {
            return Err("virtual RAM address input geometry".into());
        }
        Ok(())
    }
}
fn bind_inputs(g: Geometry, inputs: &[Claim], ts: &mut Transcript) -> Vec<F> {
    let mut values = vec![];
    for (_, p, v) in inputs {
        values.extend_from_slice(p);
        values.push(*v);
    }
    msumcheck::absorb_frame(
        ts,
        dom::TWIST,
        b"virtual-ram-address-inputs-v1",
        &[
            g.log_t as u64,
            g.a_rom as u64,
            crate::memwire::RAM_A as u64,
            crate::memwire::RAM_D as u64,
            inputs.len() as u64,
            SegId::RamWa.code() as u64,
        ],
        0,
        &values,
    );
    (0..inputs.len())
        .map(|_| ts.challenge_field256(dom::TWIST))
        .collect()
}
fn bind_terminals(proof: &Proof, ts: &mut Transcript) {
    let mut values = proof.components.clone();
    values.push(proof.store);
    values.extend_from_slice(&proof.low);
    msumcheck::absorb_frame(
        ts,
        dom::TWIST,
        b"virtual-ram-address-terminals-v1",
        &[proof.rounds.len() as u64],
        0,
        &values,
    );
}
fn bool_point(x: usize, n: usize) -> Vec<F> {
    (0..n)
        .map(|b| F::from_k(K(((x >> b) & 1) as u128)))
        .collect()
}
fn col_claim(
    layout: &Layout,
    id: SegId,
    offset: u32,
    row: &[F],
    value: F,
) -> Result<Claim, String> {
    let col = layout.col_base(id) + offset as u64;
    let sc = layout
        .seg_subcubes()
        .into_iter()
        .find(|s| s.id == Some(id) && col >= s.start && col < s.start + (1u64 << s.log_len))
        .ok_or("virtual RAM address direct column geometry")?;
    let mut p = bool_point((col - sc.start) as usize, sc.log_len as usize);
    p.extend_from_slice(row);
    Ok((id.code(), p, value))
}
fn emit(g: Geometry, proof: &Proof, rho: &[F]) -> Result<Vec<Claim>, String> {
    let w = width();
    let row = &rho[w..];
    let mut out = vec![];
    for (h, &v) in proof.components.iter().enumerate() {
        out.push((crate::memwire::AUX_OH_RAMW + h as u32, rho.to_vec(), v));
    }
    let layout = Layout::new(g.a_rom, 30, g.log_t as u32);
    out.push(col_claim(
        &layout,
        SegId::Flags,
        crate::memwire::FLAGS_STORE_EN,
        row,
        proof.store,
    )?);
    for (b, &v) in proof.low.iter().enumerate() {
        out.push(col_claim(&layout, SegId::LowBits, b as u32, row, v)?);
    }
    Ok(out)
}
fn high_value(weights: &[F], chunk: usize, point: &[F]) -> F {
    (0..width()).fold(F::ZERO, |s, b| {
        s.add(weights[3 + chunk * width() + b].mul(point[b]))
    })
}

pub fn prove(
    g: Geometry,
    inputs: &[Claim],
    write_addresses: &[usize],
    store: &[bool],
    low: &[[u8; 3]],
    ts: &mut Transcript,
) -> Result<(Proof, Vec<Claim>), String> {
    g.check(inputs)?;
    let (w, d, t) = (width(), crate::memwire::RAM_D, 1usize << g.log_t);
    if write_addresses.len() != t
        || store.len() != t
        || low.len() != t
        || write_addresses
            .iter()
            .any(|a| *a >= 1usize << crate::memwire::RAM_A)
        || low.iter().flatten().any(|b| *b > 1)
    {
        return Err("virtual RAM address witness geometry".into());
    }
    let alpha = bind_inputs(g, inputs, ts);
    let components: Vec<CFactor> = (0..d)
        .map(|h| {
            CFactor::sparse8(
                write_addresses
                    .iter()
                    .enumerate()
                    .map(|(j, a)| (((a >> (h * w)) & ((1 << w) - 1)) | (j << w)) as u64)
                    .collect(),
                (0..w + g.log_t).collect(),
            )
        })
        .collect();
    let mut flag = BitTab::zeroed(t);
    for (j, &s) in store.iter().enumerate() {
        if s {
            flag.set_bit(j);
        }
    }
    let flag = CFactor::tab8p(Arc::new(flag), (w..w + g.log_t).collect());
    let mut products = vec![];
    for ((_, p, _), &a) in inputs.iter().zip(&alpha) {
        let cw = mpoly::eq_table256(&p[..5]);
        let er: Vec<F> = mpoly::eq_table256(&p[5..])
            .into_iter()
            .map(|v| a.mul(v))
            .collect();
        let eq = CFactor::Tab {
            src: Arc::new(er),
            pos: (w..w + g.log_t).collect(),
        };
        for h in 0..d {
            let look = (0..1usize << w)
                .map(|x| high_value(&cw, h, &bool_point(x, w)))
                .collect();
            products.push(vec![
                eq.clone(),
                components[h].clone(),
                CFactor::Tab {
                    src: Arc::new(look),
                    pos: (0..w).collect(),
                },
            ]);
        }
        let weighted_low: Vec<F> = (0..t)
            .map(|j| {
                (0..3).fold(
                    F::ZERO,
                    |s, b| if low[j][b] == 1 { s.add(cw[b]) } else { s },
                )
            })
            .collect();
        products.push(vec![
            eq,
            CFactor::eq(vec![K::ZERO; w], (0..w).collect()),
            flag.clone(),
            CFactor::Tab {
                src: Arc::new(weighted_low),
                pos: (w..w + g.log_t).collect(),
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
        w + g.log_t,
        &mut rec,
        dom::TWIST,
        msumcheck::engine_threads(),
    )
    .map_err(|e| format!("virtual RAM address prove: {e}"))?;
    let er = mpoly::eq_table256(&rec.chal[w..]);
    let proof = Proof {
        rounds,
        components: (0..d).map(|h| finals[h][1]).collect(),
        store: finals[d][2],
        low: (0..3)
            .map(|b| {
                (0..t).fold(
                    F::ZERO,
                    |s, j| if low[j][b] == 1 { s.add(er[j]) } else { s },
                )
            })
            .collect(),
    };
    let claims = emit(g, &proof, &rec.chal)?;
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
    let (w, d) = (width(), crate::memwire::RAM_D);
    if proof.rounds.len() != w + g.log_t || proof.components.len() != d || proof.low.len() != 3 {
        return Err("virtual RAM address proof shape".into());
    }
    let alpha = bind_inputs(g, inputs, ts);
    let total = inputs
        .iter()
        .zip(&alpha)
        .fold(F::ZERO, |s, ((_, _, v), a)| s.add(v.mul(*a)));
    let mut check = SumcheckVerifier::new(total, w + g.log_t);
    for (i, r) in proof.rounds.iter().enumerate() {
        check
            .round(ts, dom::TWIST, r, if i < w { 2 } else { 3 })
            .map_err(|e| format!("virtual RAM address round: {e}"))?;
    }
    let rho = &check.challenges;
    let zero = rho[..w].iter().fold(F::ONE, |s, r| s.mul(F::ONE.add(*r)));
    let mut end = F::ZERO;
    for ((_, p, _), a) in inputs.iter().zip(&alpha) {
        let cw = mpoly::eq_table256(&p[..5]);
        let high = (0..d).fold(F::ZERO, |s, h| {
            s.add(proof.components[h].mul(high_value(&cw, h, &rho[..w])))
        });
        let low = (0..3).fold(F::ZERO, |s, b| s.add(cw[b].mul(proof.low[b])));
        end = end.add(
            a.mul(mpoly::eq_points256(&p[5..], &rho[w..]))
                .mul(high.add(zero.mul(proof.store).mul(low))),
        );
    }
    check
        .final_check(end)
        .map_err(|e| format!("virtual RAM address terminal: {e}"))?;
    let out = emit(g, proof, rho)?;
    bind_terminals(proof, ts);
    Ok(out)
}
pub fn to_bytes(proof: &Proof) -> Vec<u8> {
    let mut b = vec![];
    put_u32(&mut b, proof.rounds.len() as u32);
    for r in &proof.rounds {
        put_fields256(&mut b, r);
    }
    put_fields256(&mut b, &proof.components);
    put_field256(&mut b, proof.store);
    put_fields256(&mut b, &proof.low);
    b
}
pub fn from_bytes(bytes: &[u8], g: Geometry, inputs: &[Claim]) -> Result<Proof, String> {
    g.check(inputs)?;
    let mut r = SectionReader::new(bytes);
    let n = r.u32().map_err(|e| e.to_string())? as usize;
    if n != width() + g.log_t {
        return Err("virtual RAM address wire rounds".into());
    }
    let rounds = (0..n)
        .map(|i| {
            r.fields256(if i < width() { 3 } else { 4 })
                .map_err(|e| e.to_string())
        })
        .collect::<Result<_, _>>()?;
    let components = r
        .fields256(crate::memwire::RAM_D)
        .map_err(|e| e.to_string())?;
    let store = r.field256().map_err(|e| e.to_string())?;
    let low = r.fields256(3).map_err(|e| e.to_string())?;
    if !r.done() {
        return Err("virtual RAM address trailing bytes".into());
    }
    Ok(Proof {
        rounds,
        components,
        store,
        low,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn point(n: usize, seed: u32) -> Vec<F> {
        let mut t = Transcript::new("virtual-address-oracle");
        t.absorb_u32(dom::TWIST, seed);
        (0..n).map(|_| t.challenge_field256(dom::TWIST)).collect()
    }
    fn eval(words: &[u32], p: &[F]) -> F {
        let c = mpoly::eq_table256(&p[..5]);
        let r = mpoly::eq_table256(&p[5..]);
        words.iter().enumerate().fold(F::ZERO, |s, (j, w)| {
            s.add(r[j].mul((0..32).fold(
                F::ZERO,
                |s, b| if (w >> b) & 1 == 1 { s.add(c[b]) } else { s },
            )))
        })
    }
    #[test]
    fn virtual_ram_address_original_points_reduce_to_chunks_and_existing_low_bits() {
        let g = Geometry { log_t: 4, a_rom: 6 };
        let t = 1 << g.log_t;
        let store: Vec<bool> = (0..t).map(|j| j % 3 != 0).collect();
        let low: Vec<[u8; 3]> = (0..t)
            .map(|j| std::array::from_fn(|b| (((j * 5 + 3) >> b) & 1) as u8))
            .collect();
        let addr: Vec<usize> = (0..t)
            .map(|j| {
                if store[j] {
                    (j * 0x13af_0763) & ((1 << crate::memwire::RAM_A) - 1)
                } else {
                    0
                }
            })
            .collect();
        let words: Vec<u32> = (0..t)
            .map(|j| {
                ((addr[j] << 3)
                    | if store[j] {
                        (low[j][0] as usize)
                            | ((low[j][1] as usize) << 1)
                            | ((low[j][2] as usize) << 2)
                    } else {
                        0
                    }) as u32
            })
            .collect();
        let p = point(5 + g.log_t, 0);
        let mut padding = bool_point(31, 5);
        padding.extend(point(g.log_t, 1));
        let mut lowpoint = bool_point(0, 5);
        lowpoint.extend(point(g.log_t, 2));
        let inputs = vec![
            (SegId::RamWa.code(), p.clone(), eval(&words, &p)),
            (SegId::RamWa.code(), padding, F::ZERO),
            (
                SegId::RamWa.code(),
                lowpoint.clone(),
                eval(&words, &lowpoint),
            ),
        ];
        let start = || {
            let mut t = Transcript::new("virtual-address-consumer");
            t.absorb_bytes(dom::PCS, &[68; 32]);
            t
        };
        let mut tp = start();
        let (proof, claims) = prove(g, &inputs, &addr, &store, &low, &mut tp).unwrap();
        let proof = from_bytes(&to_bytes(&proof), g, &inputs).unwrap();
        let mut tv = start();
        let checked = verify(g, &inputs, &proof, &mut tv).unwrap();
        assert_eq!(claims, checked);
        assert_eq!(
            tp.challenge_field256(dom::PCS),
            tv.challenge_field256(dom::PCS)
        );
        let w = width();
        let row = &checked[0].1[w..];
        let er = mpoly::eq_table256(row);
        for (code, p, v) in &checked {
            let expected = if *code >= crate::memwire::AUX_OH_RAMW {
                let h = (*code - crate::memwire::AUX_OH_RAMW) as usize;
                let ec = mpoly::eq_table256(&p[..w]);
                addr.iter().enumerate().fold(F::ZERO, |s, (j, a)| {
                    s.add(er[j].mul(ec[(a >> (h * w)) & ((1 << w) - 1)]))
                })
            } else if *code == SegId::Flags.code() {
                assert_eq!(
                    &p[..5],
                    bool_point(crate::memwire::FLAGS_STORE_EN as usize, 5)
                );
                (0..t).fold(F::ZERO, |s, j| if store[j] { s.add(er[j]) } else { s })
            } else {
                assert_eq!(*code, SegId::LowBits.code());
                assert!(p[..2].iter().all(|r| *r == F::ZERO || *r == F::ONE));
                let b = p[..2]
                    .iter()
                    .enumerate()
                    .fold(0, |x, (b, r)| x | ((usize::from(*r == F::ONE)) << b));
                assert!(b < 3);
                (0..t).fold(
                    F::ZERO,
                    |s, j| if low[j][b] == 1 { s.add(er[j]) } else { s },
                )
            };
            assert_eq!(*v, expected);
        }
        for i in 0..inputs.len() {
            let mut bad = inputs.clone();
            bad[i].2 = bad[i].2.add(F {
                lo: K::ZERO,
                hi: K::ONE,
            });
            assert!(verify(g, &bad, &proof, &mut start()).is_err());
        }
        for field in 0..4 {
            let mut bad = proof.clone();
            match field {
                0 => bad.rounds[0][0] = bad.rounds[0][0].add(F::ONE),
                1 => bad.components[0] = bad.components[0].add(F::ONE),
                2 => bad.store = bad.store.add(F::ONE),
                _ => bad.low[0] = bad.low[0].add(F::ONE),
            }
            assert!(verify(g, &inputs, &bad, &mut start()).is_err());
        }
        assert!(from_bytes(&[to_bytes(&proof), vec![0]].concat(), g, &inputs).is_err());
        println!("VIRTUAL_RAM_ADDRESS original F256 byte addresses match independent masked word-address/low-bit model; padding zero; emitted chunk/flag/lowbit claims match oracle; modified proofs rejected");
    }
}
