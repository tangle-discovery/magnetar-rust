//! Native consumer diagnostics. Output is raw case data for score_probe.py.
//! This exercises the unintegrated APIs; it is not a C3 soundness certificate.
use marith::layout::{Layout, SegId};
use mfield::{tower256::F256, K};
use mhash::Transcript;
use mmem::twist::TwistTrace;
use mpoly::{PolyId, VirtualClaim};
use mprove::{memwire256 as tw, memwire_stages256 as sh, virtual_discharge as vd};

fn point(n: usize, label: &str) -> Vec<F256> {
    let mut tr = Transcript::new(label);
    (0..n).map(|_| tr.challenge_field256(73)).collect()
}
fn bit_eval(bits: &[u8], pt: &[F256]) -> F256 {
    mpoly::fold_table256(
        &bits
            .iter()
            .map(|&b| F256::from_k(K(b as u128)))
            .collect::<Vec<_>>(),
        pt,
    )
}
fn word_eval(words: &[u64], col: &[F256], row: &[F256]) -> F256 {
    let cw = mpoly::eq_table256(col);
    let rw = mpoly::eq_table256(row);
    words.iter().zip(rw).fold(F256::ZERO, |a, (&w, r)| {
        let v = (0..64)
            .filter(|&i| (w >> i) & 1 == 1)
            .fold(F256::ZERO, |v, i| v + cw[i]);
        a + r * v
    })
}
fn simulation(trace: &TwistTrace, words: &[u64]) -> Vec<Vec<u64>> {
    let mut cells = std::collections::HashMap::new();
    for (i, &v) in words.iter().enumerate() {
        cells.insert(i, v);
    }
    let p = trace.read_addrs.len();
    let mut out = vec![Vec::new(); p + 1];
    for j in 0..(1 << trace.n) {
        for s in 0..p {
            out[s].push(cells.get(&trace.read_addrs[s][j]).copied().unwrap_or(0));
        }
        let addr = trace.write_addrs[j];
        let after = cells.get(&addr).copied().unwrap_or(0) ^ trace.incs[j];
        cells.insert(addr, after);
        out[p].push(after);
    }
    out
}
fn emit(name: &str, consumer: bool, residual: usize, addresses: usize, initial: usize) {
    println!("{name}\t{consumer}\t{residual}\t{addresses}\t{initial}");
}
fn residual_errors(
    residuals: &vd::TwistResiduals,
    trace: &TwistTrace,
    params: &tw::TwistStageParams,
    words: &[u64],
    aux: &[(u32, msumcheck::BitTab)],
) -> (usize, usize, usize) {
    let pcs = residuals
        .pcs
        .iter()
        .filter(|c| {
            let PolyId::Aux(code) = c.poly else {
                return true;
            };
            let Some((_, tab)) = aux
                .iter()
                .find(|(k, t)| *k == code && t.bits == 1usize << c.point.len())
            else {
                return true;
            };
            bit_eval(&tab.to_bytes(), &c.point) != c.value
        })
        .count();
    let seqs: Vec<_> = trace
        .read_addrs
        .iter()
        .chain(std::iter::once(&trace.write_addrs))
        .collect();
    let addr = residuals
        .addresses
        .iter()
        .filter(|o| {
            o.bits.iter().enumerate().any(|(bit, &value)| {
                let table: Vec<_> = seqs[o.sequence]
                    .iter()
                    .map(|&a| ((a >> bit) & 1) as u8)
                    .collect();
                bit_eval(&table, &o.cycle_point) != value
            })
        })
        .count();
    let initial = residuals
        .ram0
        .iter()
        .filter(|c| {
            if params.regs || c.poly != PolyId::Ram0 {
                return true;
            }
            word_eval(words, &c.point[..6], &c.point[6..]) != c.value
        })
        .count();
    (pcs, addr, initial)
}
fn run_twist(regs: bool) {
    let n = 3;
    let p = if regs { 2 } else { 1 };
    let mut words = if regs {
        vec![0; 64]
    } else {
        (0..8)
            .map(|i| 0x1234_5678_90ab_cdefu64.rotate_left(i * 7))
            .collect()
    };
    if regs {
        words[mmem::twist::REG_SP_INDEX] = mmem::twist::REG_SP_WORD;
    }
    let trace = TwistTrace {
        n,
        a: if regs { 6 } else { 27 },
        read_addrs: (0..p)
            .map(|s| (0..8).map(|j| (j * 3 + s + 2) % 8).collect())
            .collect(),
        write_addrs: (0..8).map(|j| (j + 2) % 8).collect(),
        incs: (0..8)
            .map(|j| 0xfedc_ba98_7654_3210u64.rotate_left(j * 9))
            .collect(),
        m0: words.clone(),
    };
    let params = tw::TwistStageParams {
        a: trace.a,
        d: if regs { 2 } else { 3 },
        n,
        p,
        log_words: if regs { 0 } else { 3 },
        regs,
        inc_code: if regs {
            tw::AUX_INC_REGS
        } else {
            tw::AUX_INC_RAM
        },
        prior_row_low: false,
    };
    let codes = if regs {
        vec![SegId::Rs1v.code(), SegId::Rs2v.code(), SegId::Rdv.code()]
    } else {
        vec![SegId::RamR.code(), SegId::RamWv.code()]
    };
    let cycle = point(n, "virtual-probe-cycle");
    let column = point(6, "virtual-probe-column");
    let pt = [cycle.clone(), column.clone()].concat();
    let refs = simulation(&trace, &words);
    let incoming: Vec<_> = codes
        .iter()
        .zip(&refs)
        .map(|(&code, ws)| VirtualClaim {
            poly: PolyId::Segment(code),
            point: pt.clone(),
            value: word_eval(ws, &column, &cycle),
        })
        .collect();
    assert!(incoming.iter().any(|c| c.value != F256::ZERO));
    assert!(column.iter().chain(&cycle).all(|r| r.hi != K::ZERO));
    let ts = if regs {
        "virtual-regs-probe"
    } else {
        "virtual-ram-probe"
    };
    let out = tw::twist_stage_prove_at(
        &mut Transcript::new(ts),
        &trace,
        &params,
        if regs { &[] } else { &words },
        codes,
        &column,
        &cycle,
    )
    .unwrap();
    let wire = tw::twist_stage_to_bytes(&out.proof);
    let proof = tw::twist_stage_from_bytes(&wire).unwrap();
    let prefix = if regs { "regs" } else { "ram" };
    let check =
        |name: &str, inc: &[VirtualClaim], pf: &tw::TwistStageProof| match vd::verify_twist_values(
            &mut Transcript::new(ts),
            &params,
            inc,
            pf,
        ) {
            Err(_) => emit(&format!("{prefix}_{name}"), false, 0, 0, 0),
            Ok(r) => {
                let (a, b, c) = residual_errors(&r, &trace, &params, &words, &out.aux);
                emit(&format!("{prefix}_{name}"), true, a, b, c);
            }
        };
    check("honest", &incoming, &proof);
    let mut changed = incoming.clone();
    changed[0].value = changed[0].value + F256::ONE;
    check("value", &changed, &proof);
    let mut changed = incoming.clone();
    for c in &mut changed {
        c.point[0].hi = c.point[0].hi + K::ONE;
    }
    check("cycle", &changed, &proof);
    let mut changed = incoming.clone();
    for c in &mut changed {
        c.point[n].hi = c.point[n].hi + K::ONE;
    }
    check("column", &changed, &proof);
    let mut changed = incoming.clone();
    changed[0].poly = PolyId::Segment(SegId::ShiftOut.code());
    check("consumer", &changed, &proof);
    let mut changed = incoming.clone();
    changed.push(incoming[0].clone());
    check("duplicate", &changed, &proof);
    check("missing", &[], &proof);
    let mut bad = proof.clone();
    bad.i2[0].sc.rounds[0].0[0].hi = bad.i2[0].sc.rounds[0].0[0].hi + K::ONE;
    check("round", &incoming, &bad);
    let mut bad = proof.clone();
    bad.prior[0] = bad.prior[0] + F256::ONE;
    check("prior", &incoming, &bad);
    let mut bad = proof.clone();
    bad.q[0].hi = bad.q[0].hi + K::ONE;
    check("point_echo", &incoming, &bad);
    if !regs {
        let r =
            vd::verify_twist_values(&mut Transcript::new(ts), &params, &incoming, &proof).unwrap();
        let mut wrong = words.clone();
        wrong[3] ^= 1;
        let (a, b, c) = residual_errors(&r, &trace, &params, &wrong, &out.aux);
        emit("ram_initial_memory", true, a, b, c);
    }
    let r = vd::verify_twist_values(&mut Transcript::new(ts), &params, &incoming, &proof).unwrap();
    let mut wrong_aux = out.aux.clone();
    wrong_aux[0].1.set_bit(0);
    // Choose an actually changed bit, even if bit0 was already set.
    let tab = &mut wrong_aux[0].1;
    if tab.bit(0) == out.aux[0].1.bit(0) {
        tab.set_bit(1);
    }
    let (a, b, c) = residual_errors(&r, &trace, &params, &words, &wrong_aux);
    emit(&format!("{prefix}_auxiliary"), true, a, b, c);
}
fn run_shift() {
    let layout = Layout::new(6, 30, 3);
    let src: Vec<_> = (0..8)
        .map(|j| 0x8f32_10aa_75c3_e69bu64.rotate_left(j * 7))
        .collect();
    let routes = [
        (1, 0),
        (1, 63),
        (2, 17),
        (3, 37),
        (4, 0),
        (4, 31),
        (2, 63),
        (0, 0),
    ];
    let mut lanes = Vec::new();
    let mut dst = Vec::new();
    for (j, &(k, m)) in routes.iter().enumerate() {
        if k == 0 {
            lanes.push((0, 0));
            dst.push(0);
            continue;
        }
        let (lo, hi) = sh::lanes_pub(k, m);
        lanes.push((1u16 << lo, 1u16 << hi));
        let (kind, amt) = tw::decode_routing(1u16 << lo, 1u16 << hi);
        dst.push(mmem::router::apply_shift(kind, amt, src[j]));
    }
    let cycle = point(3, "virtual-shift-cycle");
    let col = point(6, "virtual-shift-column");
    let claim = VirtualClaim {
        poly: PolyId::Segment(SegId::ShiftOut.code()),
        point: [cycle.clone(), col.clone()].concat(),
        value: word_eval(&dst, &col, &cycle),
    };
    let out = sh::shift_stage_prove_at(
        &mut Transcript::new("virtual-shift-probe"),
        &src,
        &dst,
        &lanes,
        3,
        &col,
        &cycle,
    )
    .unwrap();
    let proof = sh::shift_stage_from_bytes(&sh::shift_stage_to_bytes(&out.proof)).unwrap();
    let check = |name: &str, c: &VirtualClaim, p: &sh::ShiftStageProof| {
        let Ok(cs) =
            vd::verify_shift_output(&mut Transcript::new("virtual-shift-probe"), &layout, c, p)
        else {
            emit(name, false, 0, 0, 0);
            return;
        };
        let mismatches = cs
            .iter()
            .filter(|c| {
                if c.poly == PolyId::Segment(SegId::Rs1v.code()) {
                    return c.value != word_eval(&src, &c.point[..6], &c.point[6..]);
                }
                if c.poly != PolyId::Segment(SegId::Fetch.code()) {
                    return true;
                }
                let col = c.point[..8].iter().enumerate().fold(0usize, |a, (i, r)| {
                    assert!(*r == F256::ZERO || *r == F256::ONE);
                    a | ((*r == F256::ONE) as usize) << i
                });
                let base = 98 + 2 * layout.a_rom as usize;
                let bits: Vec<_> = lanes
                    .iter()
                    .map(|&(lo, hi)| {
                        if col < base + 16 {
                            ((lo >> (col - base)) & 1) as u8
                        } else {
                            ((hi >> (col - base - 16)) & 1) as u8
                        }
                    })
                    .collect();
                bit_eval(&bits, &c.point[8..]) != c.value
            })
            .count();
        emit(name, true, mismatches, 0, 0);
    };
    check("shift_honest", &claim, &proof);
    let mut c = claim.clone();
    c.value = c.value + F256::ONE;
    check("shift_value", &c, &proof);
    let mut c = claim.clone();
    c.point[0].hi = c.point[0].hi + K::ONE;
    check("shift_cycle", &c, &proof);
    let mut c = claim.clone();
    c.point[3].hi = c.point[3].hi + K::ONE;
    check("shift_column", &c, &proof);
    let mut c = claim.clone();
    c.poly = PolyId::Segment(SegId::RamR.code());
    check("shift_consumer", &c, &proof);
    let mut p = proof.clone();
    p.sc.sc.rounds[0].0[0] = p.sc.sc.rounds[0].0[0] + F256::ONE;
    check("shift_round", &claim, &p);
}
fn main() {
    println!("case\tconsumer_accept\tresidual_mismatches\taddress_mismatches\tinitial_mismatches");
    run_twist(true);
    run_twist(false);
    run_shift();
    run_pullbacks();
    run_address_and_boundary();
}

fn run_pullbacks() {
    use mprove::{memstages as ms, virtual_pullback as vp};
    let layout = Layout::new(3, 30, 3);
    let n = 3;
    let addrs = [3usize, 5, 0, 7, 1, 6, 2, 4];
    let mut support = addrs
        .iter()
        .enumerate()
        .map(|(j, &a)| (j + (a << n)) as u64)
        .collect::<Vec<_>>();
    support.sort_unstable();
    let mut oh = vec![0u8; 64];
    for &i in &support {
        oh[i as usize] = 1;
    }
    let mut rom = vec![0u8; 8192];
    for b in 0..256 {
        for a in 0..8 {
            rom[a + (b << 3)] = ((a * 13 + b * 7 + (a ^ b) / 3) & 1) as u8;
        }
    }
    let mut fetch = vec![0u8; 8 * 256];
    let mut pc = vec![0u8; 8 * 4];
    for j in 0..8 {
        for b in 0..256 {
            fetch[b + (j << 8)] = rom[addrs[j] + (b << 3)];
        }
        for b in 0..3 {
            pc[b + (j << 2)] = ((addrs[j] >> b) & 1) as u8;
        }
    }
    let entry = 3u32;
    let mut cur = entry as u64;
    let mask = (1u64 << (layout.a_rom + 33)) - 1;
    let mut inc = vec![0u8; 8 * 64];
    let mut sin = inc.clone();
    let mut sout = inc.clone();
    for j in 0..8 {
        let delta = 0xa73b_15c8_9e20_4f6du64.rotate_left((j * 9) as u32) & mask;
        for b in 0..64 {
            sin[b + (j << 6)] = ((cur >> b) & 1) as u8;
            inc[b + (j << 6)] = ((delta >> b) & 1) as u8;
        }
        cur ^= delta;
        for b in 0..64 {
            sout[b + (j << 6)] = ((cur >> b) & 1) as u8;
        }
    }
    let sources = vec![
        (PolyId::Aux(ms::AUX_OHF), oh),
        (PolyId::Rom(0), rom.clone()),
        (PolyId::Segment(SegId::IncState.code()), inc.clone()),
    ];
    for (name, id, table, width) in [
        ("pc", SegId::Pc, pc, 2),
        ("fetch", SegId::Fetch, fetch, 8),
        ("state_in", SegId::StateIn, sin, 6),
        ("state_out", SegId::StateOut, sout, 6),
    ] {
        let cycle = point(n, &format!("pullback-cycle-{name}"));
        let col = point(width, &format!("pullback-column-{name}"));
        let incoming = VirtualClaim {
            poly: PolyId::Segment(id.code()),
            point: [cycle.clone(), col.clone()].concat(),
            value: bit_eval(&table, &[col, cycle].concat()),
        };
        assert_ne!(incoming.value, F256::ZERO);
        let ts = format!("pullback-{name}");
        let state = matches!(id, SegId::StateIn | SegId::StateOut);
        let proof = if state {
            vp::prove_state_claim(&mut Transcript::new(&ts), &layout, &incoming, entry, &inc)
                .unwrap()
        } else {
            vp::prove_shout_claim(
                &mut Transcript::new(&ts),
                &layout,
                &incoming,
                &support,
                &rom,
            )
            .unwrap()
        };
        let proof = ms::sc_from_bytes(&ms::sc_to_bytes(&proof)).unwrap();
        let check =
            |case: &str, c: &VirtualClaim, p: &ms::ScProof, sources: &[(PolyId, Vec<u8>)]| {
                let result = if state {
                    vp::verify_state_claim(&mut Transcript::new(&ts), &layout, c, entry, p)
                } else {
                    vp::verify_shout_claim(&mut Transcript::new(&ts), &layout, c, p)
                };
                match result {
                    Err(_) => emit(&format!("{name}_{case}"), false, 0, 0, 0),
                    Ok(residuals) => {
                        let errors = residuals
                            .iter()
                            .filter(|c| {
                                let Some((_, tab)) =
                                    sources.iter().find(|(poly, _)| *poly == c.poly)
                                else {
                                    return true;
                                };
                                bit_eval(tab, &c.point) != c.value
                            })
                            .count();
                        emit(&format!("{name}_{case}"), true, errors, 0, 0);
                    }
                }
            };
        check("honest", &incoming, &proof, &sources);
        let mut c = incoming.clone();
        c.value = c.value + F256::ONE;
        check("value", &c, &proof, &sources);
        let mut c = incoming.clone();
        c.point[0].hi = c.point[0].hi + K::ONE;
        check("cycle", &c, &proof, &sources);
        let mut c = incoming.clone();
        c.point[n].hi = c.point[n].hi + K::ONE;
        check("column", &c, &proof, &sources);
        let mut c = incoming.clone();
        c.poly = PolyId::Segment(SegId::ShiftOut.code());
        check("consumer", &c, &proof, &sources);
        let mut p = proof.clone();
        p.rounds[0][0] = p.rounds[0][0] + F256::ONE;
        check("round", &incoming, &p, &sources);
        let mut wrong = sources.clone();
        let slot = if state { 2 } else { 0 };
        wrong[slot].1[0] ^= 1;
        check("committed_source", &incoming, &proof, &wrong);
        if id == SegId::Fetch {
            let mut wrong = sources.clone();
            wrong[1].1[0] ^= 1;
            check("rom", &incoming, &proof, &wrong);
        }
        if state {
            emit(
                &format!("{name}_entry"),
                vp::verify_state_claim(
                    &mut Transcript::new(&ts),
                    &layout,
                    &incoming,
                    entry ^ 1,
                    &proof,
                )
                .is_ok(),
                0,
                0,
                0,
            );
        }
    }
}

fn run_address_and_boundary() {
    use mprove::{memstages as ms, virtual_pullback as vp};
    let layout = Layout::new(3, 30, 3);
    let n = 3;
    let addrs = (0..8)
        .map(|j| 0x1234567usize ^ (j * 0x15471))
        .collect::<Vec<_>>();
    let trace = TwistTrace {
        n,
        a: 27,
        read_addrs: vec![vec![0; 8]],
        write_addrs: addrs.clone(),
        incs: vec![0; 8],
        m0: vec![0],
    };
    let params = tw::TwistStageParams {
        a: 27,
        d: 3,
        n,
        p: 1,
        log_words: 0,
        regs: false,
        inc_code: tw::AUX_INC_RAM,
        prior_row_low: false,
    };
    let aux = tw::build_twist_aux(&trace, &params);
    let components = (0..3)
        .map(|i| {
            aux.iter()
                .find(|(c, _)| *c == tw::AUX_OH_RAMW + i)
                .unwrap()
                .1
                .clone()
        })
        .collect::<Vec<_>>();
    let mut bytes = vec![0u8; 32 * 8];
    for j in 0..8 {
        for b in 0..30 {
            bytes[b + (j << 5)] = (((addrs[j] << 3) >> b) & 1) as u8;
        }
    }
    let cycle = point(n, "ram-address-cycle");
    let col = point(5, "ram-address-column");
    let c = VirtualClaim {
        poly: PolyId::Segment(SegId::RamWa.code()),
        point: [cycle.clone(), col.clone()].concat(),
        value: bit_eval(&bytes, &[col, cycle].concat()),
    };
    let p = vp::prove_ram_address_claim(
        &mut Transcript::new("ram-address-pullback"),
        &layout,
        &c,
        &components,
    )
    .unwrap();
    let p = ms::sc_from_bytes(&ms::sc_to_bytes(&p)).unwrap();
    let check = |name: &str, c: &VirtualClaim, p: &ms::ScProof, tabs: &[msumcheck::BitTab]| {
        match vp::verify_ram_address_claim(
            &mut Transcript::new("ram-address-pullback"),
            &layout,
            c,
            p,
        ) {
            Err(_) => emit(name, false, 0, 0, 0),
            Ok(cs) => {
                let errors = cs
                    .iter()
                    .filter(|c| {
                        let PolyId::Aux(code) = c.poly else {
                            return true;
                        };
                        bit_eval(
                            &tabs[(code - tw::AUX_OH_RAMW) as usize].to_bytes(),
                            &c.point,
                        ) != c.value
                    })
                    .count();
                emit(name, true, errors, 0, 0);
            }
        }
    };
    check("ram_address_honest", &c, &p, &components);
    let mut bad = c.clone();
    bad.value = bad.value + F256::ONE;
    check("ram_address_value", &bad, &p, &components);
    let mut bad = c.clone();
    bad.point[0].hi = bad.point[0].hi + K::ONE;
    check("ram_address_cycle", &bad, &p, &components);
    let mut bad = c.clone();
    bad.point[n].hi = bad.point[n].hi + K::ONE;
    check("ram_address_column", &bad, &p, &components);
    let mut bad = c.clone();
    bad.poly = PolyId::Segment(SegId::Pc.code());
    check("ram_address_consumer", &bad, &p, &components);
    let mut bad = p.clone();
    bad.rounds[0][0] = bad.rounds[0][0] + F256::ONE;
    check("ram_address_round", &c, &bad, &components);
    let mut bad = components.clone();
    bad[0].set_bit(0);
    check("ram_address_committed_source", &c, &p, &bad);

    let addrs = [3usize, 5, 0, 7, 1, 6, 2, 4];
    let mut oh = vec![0u8; 64];
    for (j, &a) in addrs.iter().enumerate() {
        oh[j + (a << n)] = 1;
    }
    let proof =
        vp::prove_shout_address(&mut Transcript::new("shout-address-proof"), &layout, &addrs)
            .unwrap();
    let wire = proof.to_bytes();
    let proof = vp::ShoutAddressProof::from_bytes(&wire, &layout).unwrap();
    assert_eq!(wire, proof.to_bytes());
    emit(
        "shout_address_truncated",
        vp::ShoutAddressProof::from_bytes(&wire[..wire.len() - 1], &layout).is_ok(),
        0,
        0,
        0,
    );
    let mut trail = wire.clone();
    trail.push(0);
    emit(
        "shout_address_trailing",
        vp::ShoutAddressProof::from_bytes(&trail, &layout).is_ok(),
        0,
        0,
        0,
    );
    let mut wrong_version = wire.clone();
    wrong_version[0] = 2;
    emit(
        "shout_address_version",
        vp::ShoutAddressProof::from_bytes(&wrong_version, &layout).is_ok(),
        0,
        0,
        0,
    );
    let residuals =
        vp::verify_shout_address(&mut Transcript::new("shout-address-proof"), &layout, &proof)
            .unwrap();
    let mismatch = |tab: &[u8]| {
        residuals
            .iter()
            .filter(|c| c.poly != PolyId::Aux(ms::AUX_OHF) || bit_eval(tab, &c.point) != c.value)
            .count()
    };
    emit("shout_address_honest", true, mismatch(&oh), 0, 0);
    let mut bad = oh.clone();
    bad[0] ^= 1;
    emit("shout_address_committed_source", true, mismatch(&bad), 0, 0);
    let mut wrong_layout = layout.clone();
    wrong_layout.a_rom = 4;
    emit(
        "shout_address_geometry",
        vp::verify_shout_address(
            &mut Transcript::new("shout-address-proof"),
            &wrong_layout,
            &proof,
        )
        .is_ok(),
        0,
        0,
        0,
    );
    let mut bad =
        vp::prove_shout_address(&mut Transcript::new("shout-address-proof"), &layout, &addrs)
            .unwrap();
    bad.collision.sc.sc.rounds[0].0[0] = bad.collision.sc.sc.rounds[0].0[0] + F256::ONE;
    emit(
        "shout_address_round",
        vp::verify_shout_address(&mut Transcript::new("shout-address-proof"), &layout, &bad)
            .is_ok(),
        0,
        0,
        0,
    );

    let direct = VirtualClaim {
        poly: PolyId::Segment(SegId::IncState.code()),
        point: vec![F256::ONE; 9],
        value: F256::ONE,
    };
    let virtual_ = VirtualClaim {
        poly: PolyId::Segment(SegId::StateIn.code()),
        point: vec![F256::ONE; 9],
        value: F256::ONE,
    };
    emit(
        "terminal_direct_honest",
        vd::check_final_residuals(&[direct.clone()], &[(direct.poly, 9)]).is_ok(),
        0,
        0,
        0,
    );
    emit(
        "terminal_virtual",
        vd::check_final_residuals(&[virtual_.clone()], &[(virtual_.poly, 9)]).is_ok(),
        0,
        0,
        0,
    );
    emit(
        "terminal_unknown_geometry",
        vd::check_final_residuals(&[direct.clone()], &[(direct.poly, 8)]).is_ok(),
        0,
        0,
        0,
    );
    emit(
        "terminal_hidden_virtual",
        vd::check_final_residuals(&[direct.clone()], &[(direct.poly, 9), (virtual_.poly, 9)])
            .is_ok(),
        0,
        0,
        0,
    );
    emit(
        "terminal_empty_hidden_virtual",
        vd::check_final_residuals(&[], &[(virtual_.poly, 9)]).is_ok(),
        0,
        0,
        0,
    );
    let selected = vd::direct_witness_subcubes(&layout);
    emit(
        "direct_geometry_honest",
        selected
            .iter()
            .all(|sc| sc.id.is_some_and(vd::is_direct_segment)),
        0,
        0,
        0,
    );
    let inputs = layout
        .seg_subcubes()
        .into_iter()
        .map(|sc| VirtualClaim {
            poly: PolyId::Segment(sc.id.unwrap().code()),
            point: vec![F256::ONE; sc.log_len as usize + n],
            value: F256::ONE,
        })
        .collect::<Vec<_>>();
    let partition = vd::partition_vs_claims(&layout, &inputs).unwrap();
    emit(
        "partition_shape_honest",
        partition.1.len() == 11 && partition.0.len() == selected.len(),
        0,
        0,
        0,
    );
    emit(
        "partition_missing",
        vd::partition_vs_claims(&layout, &inputs[..inputs.len() - 1]).is_ok(),
        0,
        0,
        0,
    );
    let geometry = vd::direct_witness_geometry(&layout);
    emit(
        "resolve_direct_honest",
        vd::resolve_final_residuals(&layout, &partition.0, &geometry).is_ok(),
        0,
        0,
        0,
    );
    let mut duplicate = vd::direct_witness_geometry(&layout);
    let g = &geometry[0];
    duplicate.push(vd::CommittedGeometry {
        poly: g.poly,
        variables: g.variables,
        witness_subcube: g.witness_subcube,
    });
    emit(
        "resolve_duplicate_geometry",
        vd::resolve_final_residuals(&layout, &partition.0, &duplicate).is_ok(),
        0,
        0,
        0,
    );
    let subcubes = layout.seg_subcubes();
    let cube = *subcubes
        .iter()
        .find(|s| {
            s.id == Some(SegId::Alu)
                && subcubes
                    .iter()
                    .filter(|t| t.id == s.id && t.log_len == s.log_len)
                    .count()
                    > 1
        })
        .unwrap();
    let c = VirtualClaim {
        poly: PolyId::Segment(SegId::Alu.code()),
        point: vec![F256::ONE; cube.log_len as usize + n],
        value: F256::ONE,
    };
    let loc = vd::WitnessLocation {
        start: cube.start,
        log_columns: cube.log_len,
    };
    let geometry = vd::CommittedGeometry {
        poly: c.poly,
        variables: c.point.len(),
        witness_subcube: Some(loc),
    };
    emit(
        "terminal_located_honest",
        vd::check_located_final_residuals(
            &layout,
            &[vd::LocatedClaim {
                claim: c.clone(),
                witness_subcube: Some(loc),
            }],
            std::slice::from_ref(&geometry),
        )
        .is_ok(),
        0,
        0,
        0,
    );
    emit(
        "terminal_missing_location",
        vd::check_located_final_residuals(
            &layout,
            &[vd::LocatedClaim {
                claim: c.clone(),
                witness_subcube: None,
            }],
            std::slice::from_ref(&geometry),
        )
        .is_ok(),
        0,
        0,
        0,
    );
    emit(
        "terminal_wrong_location",
        vd::check_located_final_residuals(
            &layout,
            &[vd::LocatedClaim {
                claim: c,
                witness_subcube: Some(vd::WitnessLocation {
                    start: loc.start + 1,
                    log_columns: loc.log_columns,
                }),
            }],
            &[geometry],
        )
        .is_ok(),
        0,
        0,
        0,
    );
}
