//! factor-diff (diagnostic): load a MAGNETAR_DUMP_FACTORS capture, replay
//! the recorded challenge sequence through prove_compact and a materialized
//! SumcheckBuilder, diff every round polynomial per product, and at the
//! first bad round diff every dense-path entry pair (u, v) per factor
//! against the materialized tables. Not part of the product surface.
use mfield::tower256::F256;
use mfield::K;
use msumcheck::{CFactor, ChallengeSource, SumcheckBuilder};
use std::sync::Arc;

struct Replay {
    chal: Vec<F256>,
    next: usize,
    absorbed: mhash::Transcript,
}
impl ChallengeSource for Replay {
    fn absorb_bytes(&mut self, dom: u32, bytes: &[u8]) {
        // Preserve message framing while replaying the capture's fixed draws.
        // This diagnostic compares arithmetic; its draws do not certify a proof.
        self.absorbed.absorb_bytes(dom, bytes);
    }

    fn challenge_field(&mut self, _d: u32) -> K {
        K::ONE
    }
    fn challenge_field256(&mut self, _d: u32) -> F256 {
        let v = self.chal[self.next.min(self.chal.len() - 1)];
        self.next += 1;
        v
    }
}

fn rd_u64(b: &[u8], o: &mut usize) -> u64 {
    let v = u64::from_le_bytes(b[*o..*o + 8].try_into().unwrap());
    *o += 8;
    v
}
fn rd_u128(b: &[u8], o: &mut usize) -> u128 {
    let v = u128::from_le_bytes(b[*o..*o + 16].try_into().unwrap());
    *o += 16;
    v
}
fn rd_f256(b: &[u8], o: &mut usize) -> F256 {
    F256 {
        lo: K(rd_u128(b, o)),
        hi: K(rd_u128(b, o)),
    }
}
fn rd_u8(b: &[u8], o: &mut usize) -> u8 {
    let v = b[*o];
    *o += 1;
    v
}

fn load(path: &str) -> (usize, Vec<F256>, Vec<Vec<CFactor>>) {
    let b = std::fs::read(path).unwrap();
    let mut o = 0usize;
    let nv = rd_u64(&b, &mut o) as usize;
    let nr = rd_u64(&b, &mut o) as usize;
    let rho: Vec<F256> = (0..nr).map(|_| rd_f256(&b, &mut o)).collect();
    let np = rd_u64(&b, &mut o) as usize;
    let mut prods = Vec::new();
    for _ in 0..np {
        let nf = rd_u64(&b, &mut o) as usize;
        let mut prod = Vec::new();
        for _ in 0..nf {
            let tag = rd_u8(&b, &mut o);
            match tag {
                0 | 7 => {
                    let n = rd_u64(&b, &mut o) as usize;
                    let pt: Vec<F256> = (0..n).map(|_| if tag == 7 {
                        rd_f256(&b, &mut o)
                    } else { F256::from_k(K(rd_u128(&b, &mut o))) }).collect();
                    let np2 = rd_u64(&b, &mut o) as usize;
                    let pos: Vec<usize> = (0..np2).map(|_| rd_u64(&b, &mut o) as usize).collect();
                    let scalar = rd_f256(&b, &mut o);
                    prod.push(CFactor::Eq { pt, pos, scalar });
                }
                1 => {
                    let n = rd_u64(&b, &mut o) as usize;
                    let src: Vec<F256> = (0..n).map(|_| rd_f256(&b, &mut o)).collect();
                    let np2 = rd_u64(&b, &mut o) as usize;
                    let pos: Vec<usize> = (0..np2).map(|_| rd_u64(&b, &mut o) as usize).collect();
                    prod.push(CFactor::Tab {
                        src: Arc::new(src),
                        pos,
                    });
                }
                2 => {
                    let n = rd_u64(&b, &mut o) as usize;
                    let src: Vec<u8> = b[o..o + n].to_vec();
                    o += n;
                    let np2 = rd_u64(&b, &mut o) as usize;
                    let pos: Vec<usize> = (0..np2).map(|_| rd_u64(&b, &mut o) as usize).collect();
                    prod.push(CFactor::Tab8 {
                        src: Arc::new(src),
                        pos,
                    });
                }
                6 => {
                    let n = rd_u64(&b, &mut o) as usize;
                    let src = Arc::new(msumcheck::BitTab::from_bytes(&b[o..o + n]));
                    o += n;
                    let np2 = rd_u64(&b, &mut o) as usize;
                    let pos: Vec<usize> = (0..np2).map(|_| rd_u64(&b, &mut o) as usize).collect();
                    prod.push(CFactor::Tab8p { src, pos });
                }
                3 => {
                    let np2 = rd_u64(&b, &mut o) as usize;
                    let pos: Vec<usize> = (0..np2).map(|_| rd_u64(&b, &mut o) as usize).collect();
                    let weights: Vec<K> = (0..np2).map(|_| K(rd_u128(&b, &mut o))).collect();
                    let offset = rd_f256(&b, &mut o);
                    prod.push(CFactor::Bits {
                        pos,
                        weights,
                        offset,
                    });
                }
                5 => {
                    let n = rd_u64(&b, &mut o) as usize;
                    let sup: Vec<(u64, F256)> = (0..n)
                        .map(|_| {
                            let i = rd_u64(&b, &mut o);
                            (i, rd_f256(&b, &mut o))
                        })
                        .collect();
                    let np2 = rd_u64(&b, &mut o) as usize;
                    let pos: Vec<usize> = (0..np2).map(|_| rd_u64(&b, &mut o) as usize).collect();
                    prod.push(CFactor::Sparse8 {
                        sup: Arc::new(sup),
                        pos,
                    });
                }
                _ => {
                    let v = rd_f256(&b, &mut o);
                    prod.push(CFactor::Const { v });
                }
            }
        }
        prods.push(prod);
    }
    (nv, rho, prods)
}

/// Materialized value of a factor at cube point e (the ground truth the
/// generic engine sums over).
fn val(cf: &CFactor, e: usize) -> F256 {
    match cf {
        CFactor::Tab { src, pos } => src[gather(pos, e)],
        CFactor::Tab8 { src, pos } => {
            if src[gather(pos, e)] & 1 == 1 {
                F256::ONE
            } else {
                F256::ZERO
            }
        }
        CFactor::Tab8p { src, pos } => {
            if src.bit(gather(pos, e)) {
                F256::ONE
            } else {
                F256::ZERO
            }
        }
        CFactor::Sparse8 { sup, pos } => {
            let idx = gather(pos, e) as u64;
            match sup.binary_search_by_key(&idx, |(i, _)| *i) {
                Ok(k) => sup[k].1,
                Err(_) => F256::ZERO,
            }
        }
        CFactor::Eq { pt, pos, scalar } => {
            let mut a = *scalar;
            for (k, &p) in pos.iter().enumerate() {
                let bit = (e >> p) & 1;
                let f1 = pt[k];
                let f0 = F256::ONE.add(pt[k]);
                a = a.mul(if bit == 1 { f1 } else { f0 });
            }
            a
        }
        CFactor::Bits {
            pos,
            weights,
            offset,
        } => {
            let mut v = *offset;
            for (k, &p) in pos.iter().enumerate() {
                if (e >> p) & 1 == 1 {
                    v = v.add(F256::from_k(weights[k]));
                }
            }
            v
        }
        CFactor::Const { v } => *v,
    }
}
fn gather(pos: &[usize], e: usize) -> usize {
    let mut idx = 0usize;
    for (k, &p) in pos.iter().enumerate() {
        idx |= ((e >> p) & 1) << k;
    }
    idx
}

fn mat256(cf: &CFactor, num_vars: usize) -> Vec<F256> {
    // Full F256 materialization retains every equality coordinate.
    (0..(1usize << num_vars))
        .map(|e| val(cf, e))
        .collect()
}

fn main() {
    let path = std::env::args()
        .nth(1)
        .unwrap_or("/tmp/opencode/sc2-factors.bin".into());
    let (nv, rho, prods) = load(&path);
    eprintln!(
        "loaded {path}: nv={nv} rounds={} products={}",
        rho.len(),
        prods.len()
    );
    for (pi, prod) in prods.iter().enumerate() {
        for (fi, f) in prod.iter().enumerate() {
            let desc = match f {
                CFactor::Eq { pt, pos, .. } => format!("Eq(pt:{}, pos:{:?})", pt.len(), pos),
                CFactor::Tab { src, pos } => format!("Tab(src:{}, pos:{:?})", src.len(), pos),
                CFactor::Tab8 { src, pos } => {
                    let hot = src.iter().filter(|&&b| b & 1 == 1).count();
                    format!("Tab8(src:{} hot:{}, pos:{:?})", src.len(), hot, pos)
                }
                CFactor::Tab8p { src, pos } => {
                    let hot = (0..src.bits).filter(|&i| src.bit(i)).count();
                    format!("Tab8p(src:{} hot:{}, pos:{:?})", src.bits, hot, pos)
                }
                CFactor::Sparse8 { sup, pos } => {
                    format!("Sparse8(sup:{}, pos:{:?})", sup.len(), pos)
                }
                CFactor::Bits { pos, .. } => format!("Bits(pos:{:?})", pos),
                CFactor::Const { .. } => "Const".into(),
            };
            eprintln!("  product {pi} factor {fi}: {desc}");
        }
    }
    for (pi, prod) in prods.iter().enumerate() {
        // engine replay
        let mut rp = Replay {
            chal: rho.clone(),
            next: 0,
            absorbed: mhash::Transcript::new("factor-diff-replay"),
        };
        let (er, _) = msumcheck::prove_compact(vec![prod.clone()], nv, &mut rp, 7, 1).unwrap();
        // materialized replay
        let mut b = SumcheckBuilder::try_new256(vec![prod.iter().map(|f| mat256(f, nv)).collect()])
            .unwrap()
            .with_threads(1);
        let mut bad_round = None;
        for r in 0..nv {
            let w = b.round_polynomial();
            if w != er[r] {
                eprintln!("product {pi}: MISMATCH at round {r}");
                eprintln!("  eng={:02x?}", fmt(&er[r]));
                eprintln!("  ref={:02x?}", fmt(&w));
                bad_round = Some(r);
                break;
            }
            b.bind(rho[r]);
        }
        if bad_round.is_none() {
            eprintln!("product {pi}: CLEAN");
            // still print the round-2 polys for cross-checking
            let mut rp = Replay {
                chal: rho.clone(),
                next: 0,
                absorbed: mhash::Transcript::new("factor-diff-replay"),
            };
            let (er, _) = msumcheck::prove_compact(vec![prod.clone()], nv, &mut rp, 7, 1).unwrap();
            eprintln!("  eng round2 = {:02x?}", fmt(&er[2]));
            continue;
        }
        let _ = bad_round;
        eprintln!("  (per-pair dig: see engine probe below)");
    }
    // ---- deep dig on product 0's sparse path at round 2 ----
    dig_sparse(&prods[0], nv, &rho);
}

/// Verbatim copy of the engine's fold_support (compact.rs) for diagnosis.
fn fold_support_cp(sup: &[(u64, F256)], p: usize, c: F256) -> Vec<(u64, F256)> {
    let step = 1u64 << p;
    let mut out = Vec::with_capacity(sup.len());
    let mut i = 0usize;
    let mut j = 0usize;
    loop {
        while i < sup.len() && sup[i].0 & step != 0 {
            i += 1;
        }
        while j < sup.len() && sup[j].0 & step == 0 {
            j += 1;
        }
        let lo = if i < sup.len() { Some(sup[i]) } else { None };
        let hi = if j < sup.len() { Some(sup[j]) } else { None };
        match (lo, hi) {
            (Some((lidx, w0)), Some((hidx, w1))) => {
                if lidx | step == hidx {
                    let nw = w0.add(c.mul(w0.add(w1)));
                    if !nw.is_zero() {
                        out.push((lidx & (step - 1) | ((lidx >> (p + 1)) << p), nw));
                    }
                    i += 1;
                    j += 1;
                } else if (lidx | step) < hidx {
                    let nw = w0.add(c.mul(w0));
                    if !nw.is_zero() {
                        out.push((lidx & (step - 1) | ((lidx >> (p + 1)) << p), nw));
                    }
                    i += 1;
                } else {
                    let nw = c.mul(w1);
                    if !nw.is_zero() {
                        out.push((hidx & (step - 1) | ((hidx >> (p + 1)) << p), nw));
                    }
                    j += 1;
                }
            }
            (Some((lidx, w0)), None) => {
                let nw = w0.add(c.mul(w0));
                if !nw.is_zero() {
                    out.push((lidx & (step - 1) | ((lidx >> (p + 1)) << p), nw));
                }
                i += 1;
            }
            (None, Some((hidx, w1))) => {
                let nw = c.mul(w1);
                if !nw.is_zero() {
                    out.push((hidx & (step - 1) | ((hidx >> (p + 1)) << p), nw));
                }
                j += 1;
            }
            (None, None) => break,
        }
    }
    out
}

fn dig_sparse(prod: &[CFactor], nv: usize, rho: &[F256]) {
    let (eqpt, eqpos) = match &prod[0] {
        CFactor::Eq { pt, pos, .. } => (pt.clone(), pos.clone()),
        _ => unreachable!(),
    };
    let (dsrc, dpos_orig) = match &prod[2] {
        CFactor::Tab8 { src, pos } => (src.clone(), pos.clone()),
        _ => unreachable!(),
    };
    let tsrc = match &prod[1] {
        CFactor::Tab { src, pos } => (src.clone(), pos.clone()),
        _ => unreachable!(),
    };
    // engine state after rounds 0,1 (bind cube vars 0 and 1):
    // driver: Byte -> Sparse with folds over own bits 7, 7.
    let mut sup: Vec<(u64, F256)> = dsrc
        .iter()
        .enumerate()
        .filter(|(_, &b)| b & 1 == 1)
        .map(|(i, _)| (i as u64, F256::ONE))
        .collect();
    let mut dpos = dpos_orig.clone();
    for (rnd, bit) in [(0usize, 7usize), (1, 7)] {
        let p = dpos.iter().position(|&x| x == rnd).unwrap();
        dpos.remove(p);
        assert_eq!(p, bit);
        sup = fold_support_cp(&sup, p, rho[rnd]);
    }
    eprintln!(
        "dig: driver support after 2 folds: {} entries: {:?}",
        sup.len(),
        sup.iter()
            .map(|(i, w)| (format!("{:x}", i), w == &F256::ONE))
            .collect::<Vec<_>>()
    );
    // brute-force the same fold from the materialized byte table:
    let mut dense: Vec<F256> = dsrc
        .iter()
        .map(|&b| if b & 1 == 1 { F256::ONE } else { F256::ZERO })
        .collect();
    for rnd in 0..2usize {
        let p = [7usize, 7][rnd];
        let c = rho[rnd];
        let mut w = 0usize;
        for i in 0..dense.len() {
            if i & (1 << p) == 0 {
                let lo = dense[i];
                let hi = dense[i | (1 << p)];
                dense[w] = lo.add(c.mul(lo.add(hi)));
                w += 1;
            }
        }
        dense.truncate(w);
    }
    let brute: Vec<(u64, F256)> = dense
        .iter()
        .enumerate()
        .filter(|(_, v)| !v.is_zero())
        .map(|(i, &v)| (i as u64, v))
        .collect();
    if brute != sup {
        eprintln!("dig: FOLD MISMATCH engine={:?} brute={:?}", sup, brute);
    } else {
        eprintln!("dig: fold agrees with brute force ({} entries)", sup.len());
    }
    // ---- engine's round-2 enumeration vs truth ----
    let r = 2usize;
    let dpos_cur = dpos; // 17 entries
    let rrank = dpos_cur.iter().position(|&x| x == r).unwrap();
    let mut proj: Vec<u64> = sup
        .iter()
        .map(|(i, _)| {
            let step = 1u64 << rrank;
            (i & (step - 1)) | ((i >> (rrank + 1)) << rrank)
        })
        .collect();
    proj.dedup();
    let dscat: Vec<usize> = dpos_cur
        .iter()
        .enumerate()
        .filter(|(k, _)| *k != rrank)
        .map(|(k, &p)| {
            let _ = k;
            p - r - 1
        })
        .collect();
    let free_pos: Vec<usize> = (r + 1..nv)
        .filter(|v| !dpos_cur.contains(v))
        .map(|v| v - r - 1)
        .collect();
    // eq value at entry index e (remaining space, bit0 = round var):
    //   scalar_bound * prod over pos[k] >= 3 of (bit? pt : 1+pt)
    let mut scalar_bound = F256::ONE;
    for (k, &p) in eqpos.iter().enumerate() {
        if p < r {
            let f0 = F256::ONE.add(eqpt[k]);
            let f1 = eqpt[k];
            scalar_bound = scalar_bound.mul(f0.add(rho[p].mul(f0.add(f1))));
        }
    }
    let eq_val = |e: usize| -> F256 {
        let mut a = scalar_bound;
        for (k, &p) in eqpos.iter().enumerate() {
            if p == r {
                let f1 = eqpt[k];
                let f0 = F256::ONE.add(eqpt[k]);
                a = a.mul(if (e >> 0) & 1 == 1 { f1 } else { f0 });
            } else if p > r {
                let f1 = eqpt[k];
                let f0 = F256::ONE.add(eqpt[k]);
                a = a.mul(if (e >> (p - r)) & 1 == 1 { f1 } else { f0 });
            }
        }
        a
    };
    let ds_val = |e: usize| -> F256 {
        let (tsrc, tpos) = &tsrc;
        let mut idx = 0usize;
        for (k, &p) in tpos.iter().enumerate() {
            idx |= ((e >> (p - r)) & 1) << k;
        }
        tsrc[idx]
    };
    let drv_val = |e: usize| -> F256 {
        let mut idx = 0u64;
        for (k, &p) in dpos_cur.iter().enumerate() {
            idx |= (((e >> (p - r)) & 1) as u64) << k;
        }
        match sup.binary_search_by_key(&idx, |(i, _)| *i) {
            Ok(k) => sup[k].1,
            Err(_) => F256::ZERO,
        }
    };
    // engine visit set with nonzero driver contribution
    let nfree = free_pos.len();
    let mut eng_terms: std::collections::BTreeMap<usize, [F256; 3]> = Default::default();
    for &sidx in proj.iter() {
        let mut base = 0usize;
        for (k2, &off) in dscat.iter().enumerate() {
            if (sidx >> k2) & 1 == 1 {
                base |= 1usize << off;
            }
        }
        for fb in 0..(1usize << nfree) {
            let mut i = base;
            for (k, &off) in free_pos.iter().enumerate() {
                if (fb >> k) & 1 == 1 {
                    i |= 1usize << off;
                }
            }
            let e0 = i << 1;
            let e1 = e0 | 1;
            let u = [eq_val(e0), ds_val(e0), drv_val(e0)];
            let v = [eq_val(e1), ds_val(e1), drv_val(e1)];
            if u[2].is_zero() && v[2].is_zero() {
                continue;
            }
            eng_terms.insert(
                i,
                [
                    u[0].mul(u[1]).mul(u[2]),
                    v[0].mul(v[1]).mul(v[2]),
                    u[2].add(v[2]),
                ],
            );
        }
    }
    // truth: half-scan over the bound materialized product
    let half = 1usize << (nv - r - 1);
    let mut true_terms: std::collections::BTreeMap<usize, [F256; 3]> = Default::default();
    let val_bound = |e: usize| -> F256 {
        // value of the product at entry e after binding vars 0,1:
        // multilinear bind of the first two coords. Entry bit 0 = cube
        // var 2 (the round var), entry bits 1.. = cube vars 3...
        let mut acc = F256::ZERO;
        for pre in 0..4usize {
            let full = pre | ((e & 1) << 2) | ((e >> 1) << 3);
            let mut w = val(&prod[0], full)
                .mul(val(&prod[1], full))
                .mul(val(&prod[2], full));
            for (k, &c) in rho[..2].iter().enumerate() {
                let lin = if (pre >> k) & 1 == 1 {
                    c
                } else {
                    F256::ONE.add(c)
                };
                w = w.mul(lin);
            }
            acc = acc.add(w);
        }
        acc
    };
    for i in 0..half {
        let e0 = i << 1;
        let e1 = e0 | 1;
        let p0 = val_bound(e0);
        let p1 = val_bound(e1);
        if p0.is_zero() && p1.is_zero() {
            continue;
        }
        true_terms.insert(i, [p0, p1, F256::ZERO]);
    }
    eprintln!(
        "dig: engine nonzero terms={} truth nonzero terms={}",
        eng_terms.len(),
        true_terms.len()
    );
    let mut shown = 0;
    // Per-factor dissection at the first wrong/missing term.
    let probe_i: Option<usize> = true_terms.keys().next().copied();
    if let Some(i) = probe_i {
        let e0 = i << 1;
        let e1 = e0 | 1;
        // materialized eq value at entry e after binding vars 0,1
        let eq_mat = |e: usize| -> F256 {
            let mut acc = F256::ZERO;
            for pre in 0..4usize {
                let full = pre | ((e & 1) << 2) | ((e >> 1) << 3);
                let mut w = val(&prod[0], full);
                for (k, &c) in rho[..2].iter().enumerate() {
                    let lin = if (pre >> k) & 1 == 1 {
                        c
                    } else {
                        F256::ONE.add(c)
                    };
                    w = w.mul(lin);
                }
                acc = acc.add(w);
            }
            acc
        };
        let drv_mat = |e: usize| -> F256 {
            let mut acc = F256::ZERO;
            for pre in 0..4usize {
                let full = pre | ((e & 1) << 2) | ((e >> 1) << 3);
                let mut w = val(&prod[2], full);
                for (k, &c) in rho[..2].iter().enumerate() {
                    let lin = if (pre >> k) & 1 == 1 {
                        c
                    } else {
                        F256::ONE.add(c)
                    };
                    w = w.mul(lin);
                }
                acc = acc.add(w);
            }
            acc
        };
        eprintln!(
            "dig: probe i={:x} eq eng={:?} mat={:?}",
            i,
            hex(&eq_val(e0)),
            hex(&eq_mat(e0))
        );
        eprintln!(
            "dig: probe i={:x} eq eng(e1)={:?} mat(e1)={:?}",
            i,
            hex(&eq_val(e1)),
            hex(&eq_mat(e1))
        );
        eprintln!(
            "dig: probe i={:x} drv eng(e0)={:?} mat(e0)={:?} eng(e1)={:?} mat(e1)={:?}",
            i,
            hex(&drv_val(e0)),
            hex(&drv_mat(e0)),
            hex(&drv_val(e1)),
            hex(&drv_mat(e1))
        );
        eprintln!("dig: probe i={:x} ds={:?}", i, hex(&ds_val(e0)));
    }
    for (i, tv) in true_terms.iter() {
        match eng_terms.get(i) {
            None => {
                if shown < 8 {
                    eprintln!(
                        "dig: term i={:x} MISSING in engine: p0={:02x?} p1={:02x?}",
                        i,
                        hex(&tv[0]),
                        hex(&tv[1])
                    );
                    shown += 1;
                }
            }
            Some(ev) => {
                if ev[0] != tv[0] || ev[1] != tv[1] {
                    if shown < 8 {
                        eprintln!(
                            "dig: term i={:x} WRONG: eng p0={:02x?} p1={:02x?} want p0={:02x?} p1={:02x?}",
                            i, hex(&ev[0]), hex(&ev[1]), hex(&tv[0]), hex(&tv[1])
                        );
                        shown += 1;
                    }
                }
            }
        }
    }
    for i in eng_terms.keys() {
        if !true_terms.contains_key(i) && shown < 16 {
            let ev = &eng_terms[i];
            eprintln!(
                "dig: term i={:x} PHANTOM in engine: p0={:02x?} p1={:02x?}",
                i,
                hex(&ev[0]),
                hex(&ev[1])
            );
            shown += 1;
        }
    }
}

fn hex(f: &F256) -> String {
    format!("{:032x}{:032x}", f.hi.0, f.lo.0)
}

fn fmt(v: &[F256]) -> Vec<String> {
    v.iter()
        .map(|f| {
            let lo = f.lo.0;
            let hi = f.hi.0;
            format!("{:032x}{:032x}", hi, lo)
        })
        .collect()
}
