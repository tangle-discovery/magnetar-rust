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
    mpoly::fold_table256(&bits.iter().map(|&b| F256::from_k(K(b as u128))).collect::<Vec<_>>(), pt)
}
fn word_eval(words: &[u64], col: &[F256], row: &[F256]) -> F256 {
    let cw = mpoly::eq_table256(col);
    let rw = mpoly::eq_table256(row);
    words.iter().zip(rw).fold(F256::ZERO, |a, (&w, r)| {
        let v = (0..64).filter(|&i| (w >> i) & 1 == 1).fold(F256::ZERO, |v, i| v + cw[i]);
        a + r * v
    })
}
fn simulation(trace: &TwistTrace, words: &[u64]) -> Vec<Vec<u64>> {
    let mut cells = std::collections::HashMap::new();
    for (i, &v) in words.iter().enumerate() { cells.insert(i, v); }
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
    residuals: &vd::TwistResiduals, trace: &TwistTrace, params: &tw::TwistStageParams,
    words: &[u64], aux: &[(u32, msumcheck::BitTab)],
) -> (usize, usize, usize) {
    let pcs = residuals.pcs.iter().filter(|c| {
        let PolyId::Aux(code) = c.poly else { return true };
        let Some((_, tab)) = aux.iter().find(|(k, t)| *k == code && t.bits == 1usize << c.point.len()) else { return true };
        bit_eval(&tab.to_bytes(), &c.point) != c.value
    }).count();
    let seqs: Vec<_> = trace.read_addrs.iter().chain(std::iter::once(&trace.write_addrs)).collect();
    let addr = residuals.addresses.iter().filter(|o| {
        o.bits.iter().enumerate().any(|(bit, &value)| {
            let table: Vec<_> = seqs[o.sequence].iter().map(|&a| ((a >> bit) & 1) as u8).collect();
            bit_eval(&table, &o.cycle_point) != value
        })
    }).count();
    let initial = residuals.ram0.iter().filter(|c| {
        if params.regs || c.poly != PolyId::Ram0 { return true; }
        word_eval(words, &c.point[..6], &c.point[6..]) != c.value
    }).count();
    (pcs, addr, initial)
}
fn run_twist(regs: bool) {
    let n = 3;
    let p = if regs { 2 } else { 1 };
    let mut words = if regs { vec![0; 64] } else { (0..8).map(|i| 0x1234_5678_90ab_cdefu64.rotate_left(i * 7)).collect() };
    if regs { words[mmem::twist::REG_SP_INDEX] = mmem::twist::REG_SP_WORD; }
    let trace = TwistTrace {
        n, a: if regs { 6 } else { 27 },
        read_addrs: (0..p).map(|s| (0..8).map(|j| (j * 3 + s + 2) % 8).collect()).collect(),
        write_addrs: (0..8).map(|j| (j + 2) % 8).collect(),
        incs: (0..8).map(|j| 0xfedc_ba98_7654_3210u64.rotate_left(j * 9)).collect(),
        m0: words.clone(),
    };
    let params = tw::TwistStageParams {
        a: trace.a, d: if regs { 2 } else { 3 }, n, p,
        log_words: if regs { 0 } else { 3 }, regs,
        inc_code: if regs { tw::AUX_INC_REGS } else { tw::AUX_INC_RAM },
        prior_row_low: false,
    };
    let codes = if regs { vec![SegId::Rs1v.code(), SegId::Rs2v.code(), SegId::Rdv.code()] }
        else { vec![SegId::RamR.code(), SegId::RamWv.code()] };
    let cycle = point(n, "virtual-probe-cycle");
    let column = point(6, "virtual-probe-column");
    let pt = [cycle.clone(), column.clone()].concat();
    let refs = simulation(&trace, &words);
    let incoming: Vec<_> = codes.iter().zip(&refs).map(|(&code, ws)| VirtualClaim {
        poly: PolyId::Segment(code), point: pt.clone(), value: word_eval(ws, &column, &cycle),
    }).collect();
    assert!(incoming.iter().any(|c| c.value != F256::ZERO));
    assert!(column.iter().chain(&cycle).all(|r| r.hi != K::ZERO));
    let ts = if regs { "virtual-regs-probe" } else { "virtual-ram-probe" };
    let out = tw::twist_stage_prove_at(&mut Transcript::new(ts), &trace, &params,
        if regs { &[] } else { &words }, codes, &column, &cycle).unwrap();
    let wire = tw::twist_stage_to_bytes(&out.proof);
    let proof = tw::twist_stage_from_bytes(&wire).unwrap();
    let prefix = if regs { "regs" } else { "ram" };
    let check = |name: &str, inc: &[VirtualClaim], pf: &tw::TwistStageProof| {
        match vd::verify_twist_values(&mut Transcript::new(ts), &params, inc, pf) {
            Err(_) => emit(&format!("{prefix}_{name}"), false, 0, 0, 0),
            Ok(r) => { let (a,b,c) = residual_errors(&r, &trace, &params, &words, &out.aux);
                emit(&format!("{prefix}_{name}"), true, a,b,c); }
        }
    };
    check("honest", &incoming, &proof);
    let mut changed = incoming.clone(); changed[0].value = changed[0].value + F256::ONE;
    check("value", &changed, &proof);
    let mut changed = incoming.clone();
    for c in &mut changed { c.point[0].hi = c.point[0].hi + K::ONE; }
    check("cycle", &changed, &proof);
    let mut changed = incoming.clone();
    for c in &mut changed { c.point[n].hi = c.point[n].hi + K::ONE; }
    check("column", &changed, &proof);
    let mut changed = incoming.clone(); changed[0].poly = PolyId::Segment(SegId::ShiftOut.code());
    check("consumer", &changed, &proof);
    let mut changed = incoming.clone(); changed.push(incoming[0].clone());
    check("duplicate", &changed, &proof);
    check("missing", &[], &proof);
    let mut bad = proof.clone(); bad.i2[0].sc.rounds[0].0[0].hi = bad.i2[0].sc.rounds[0].0[0].hi + K::ONE;
    check("round", &incoming, &bad);
    let mut bad = proof.clone(); bad.prior[0] = bad.prior[0] + F256::ONE;
    check("prior", &incoming, &bad);
    let mut bad = proof.clone(); bad.q[0].hi = bad.q[0].hi + K::ONE;
    check("point_echo", &incoming, &bad);
    if !regs {
        let r = vd::verify_twist_values(&mut Transcript::new(ts), &params, &incoming, &proof).unwrap();
        let mut wrong = words.clone(); wrong[3] ^= 1;
        let (a,b,c) = residual_errors(&r, &trace, &params, &wrong, &out.aux);
        emit("ram_initial_memory", true, a,b,c);
    }
    let r = vd::verify_twist_values(&mut Transcript::new(ts), &params, &incoming, &proof).unwrap();
    let mut wrong_aux = out.aux.clone(); wrong_aux[0].1.set_bit(0);
    // Choose an actually changed bit, even if bit0 was already set.
    let tab = &mut wrong_aux[0].1;
    if tab.bit(0) == out.aux[0].1.bit(0) { tab.set_bit(1); }
    let (a,b,c) = residual_errors(&r, &trace, &params, &words, &wrong_aux);
    emit(&format!("{prefix}_auxiliary"), true, a,b,c);
}
fn run_shift() {
    let layout = Layout::new(6, 30, 3);
    let src: Vec<_> = (0..8).map(|j| 0x8f32_10aa_75c3_e69bu64.rotate_left(j * 7)).collect();
    let routes = [(1,0),(1,63),(2,17),(3,37),(4,0),(4,31),(2,63),(0,0)];
    let mut lanes = Vec::new(); let mut dst = Vec::new();
    for (j, &(k,m)) in routes.iter().enumerate() {
        if k == 0 { lanes.push((0,0)); dst.push(0); continue; }
        let (lo,hi) = sh::lanes_pub(k,m); lanes.push((1u16 << lo, 1u16 << hi));
        let (kind, amt) = tw::decode_routing(1u16 << lo, 1u16 << hi);
        dst.push(mmem::router::apply_shift(kind,amt,src[j]));
    }
    let cycle = point(3, "virtual-shift-cycle"); let col = point(6, "virtual-shift-column");
    let claim = VirtualClaim { poly: PolyId::Segment(SegId::ShiftOut.code()),
        point: [cycle.clone(), col.clone()].concat(), value: word_eval(&dst, &col, &cycle) };
    let out = sh::shift_stage_prove_at(&mut Transcript::new("virtual-shift-probe"), &src,&dst,&lanes,3,&col,&cycle).unwrap();
    let proof = sh::shift_stage_from_bytes(&sh::shift_stage_to_bytes(&out.proof)).unwrap();
    let check = |name: &str, c: &VirtualClaim, p: &sh::ShiftStageProof| {
        let Ok(cs) = vd::verify_shift_output(&mut Transcript::new("virtual-shift-probe"), &layout,c,p) else {
            emit(name,false,0,0,0); return;
        };
        let mismatches = cs.iter().filter(|c| {
            if c.poly == PolyId::Segment(SegId::Rs1v.code()) {
                return c.value != word_eval(&src,&c.point[..6],&c.point[6..]);
            }
            if c.poly != PolyId::Segment(SegId::Fetch.code()) { return true; }
            let col = c.point[..8].iter().enumerate().fold(0usize,|a,(i,r)| {
                assert!(*r == F256::ZERO || *r == F256::ONE); a | ((*r == F256::ONE) as usize) << i
            });
            let base = 98 + 2 * layout.a_rom as usize;
            let bits: Vec<_> = lanes.iter().map(|&(lo,hi)| {
                if col < base + 16 { ((lo >> (col-base)) & 1) as u8 }
                else { ((hi >> (col-base-16)) & 1) as u8 }
            }).collect();
            bit_eval(&bits,&c.point[8..]) != c.value
        }).count();
        emit(name,true,mismatches,0,0);
    };
    check("shift_honest",&claim,&proof);
    let mut c = claim.clone(); c.value = c.value + F256::ONE; check("shift_value",&c,&proof);
    let mut c = claim.clone(); c.point[0].hi = c.point[0].hi + K::ONE; check("shift_cycle",&c,&proof);
    let mut c = claim.clone(); c.point[3].hi = c.point[3].hi + K::ONE; check("shift_column",&c,&proof);
    let mut c = claim.clone(); c.poly = PolyId::Segment(SegId::RamR.code()); check("shift_consumer",&c,&proof);
    let mut p = proof.clone(); p.sc.sc.rounds[0].0[0] = p.sc.sc.rounds[0].0[0] + F256::ONE;
    check("shift_round",&claim,&p);
}
fn main() {
    println!("case\tconsumer_accept\tresidual_mismatches\taddress_mismatches\tinitial_mismatches");
    run_twist(true); run_twist(false); run_shift();
}
