//! Executable CPU/Tape/G endpoint integration audit.
//! Root steer a209cab5: joint-v5 source 6a125d0c; candidate Tape b776cd79.
//! Build with the pinned production rlibs using endpoint-audit/joint-v5/run_bench.py.
//! Current proof endpoints are checked; proposed virtual endpoints remain DESIGN.
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mprove::{c3, memstages::*, pcs, protocol3};
use std::{env, fs, sync::Arc};
// Disjoint ECOUT modules compile here before root registers their canonical hooks.
pub use marith::{cols, constraints, layout, r1cs, s1, visa};
pub use mprove::{memshape256, memstages, memwire256};
#[path = "../crates/marith/src/ecout_constraints.rs"]
mod ecout_constraints;
#[path = "../crates/mprove/src/ecout_third_read.rs"]
mod ecout_third_read;
include!("../artifacts/proof-size-d/tape-consumer/endpoint-audit/joint-v5/source-registry.rs");
fn h(v: F256) -> String {
    format!("{:032x}{:032x}", v.hi.0, v.lo.0)
}
fn point(p: &[F256]) -> String {
    format!(
        "[{}]",
        p.iter()
            .map(|x| format!("\"{}\"", h(*x)))
            .collect::<Vec<_>>()
            .join(",")
    )
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Endpoint {
    occurrence: usize,
    component: u32,
    point: Vec<F256>,
    value: F256,
    // The deterministic common-G identity is mandatory. A Derived label supplies none.
    g: Option<(usize, usize, u64, usize)>,
}
fn consume_endpoints(expected: &[Endpoint], candidate: &[Endpoint]) -> Result<(), String> {
    if expected.len() != candidate.len() {
        return Err("missing endpoint".into());
    }
    let mut seen = std::collections::HashSet::new();
    for e in candidate {
        if !seen.insert(e.occurrence) {
            return Err("duplicate/aliased occurrence".into());
        }
        let want = expected
            .iter()
            .find(|x| x.occurrence == e.occurrence)
            .ok_or("unregistered endpoint")?;
        if e.g.is_none() {
            return Err("unbound Derived endpoint".into());
        }
        if want != e {
            return Err(
                "forged component/value, different point, or wrong common-G identity".into(),
            );
        }
    }
    Ok(())
}
fn executable_endpoint_controls(
    scope: &str,
    claims: &[(u32, Vec<F256>, F256)],
    source_mle: &dyn Fn(u32, &[F256]) -> F256,
    ml: &mpcs::mosaic::MosaicLayout,
    codes: &[u32],
) {
    let expected: Vec<_> = claims
        .iter()
        .enumerate()
        .map(|(i, (code, p, _))| {
            let matches: Vec<_> = codes
                .iter()
                .enumerate()
                .filter(|&(j, c)| *c == *code && ml.log_len(j) == p.len())
                .collect();
            assert_eq!(matches.len(), 1, "ambiguous G alias");
            let j = matches[0].0;
            Endpoint {
                occurrence: i,
                component: *code,
                point: p.clone(),
                value: source_mle(*code, p),
                g: Some((j, ml.log_len(j), ml.suffix(j), ml.suffix_len(j))),
            }
        })
        .collect();
    let candidate: Vec<_> = claims
        .iter()
        .zip(&expected)
        .map(|((code, p, v), e)| Endpoint {
            occurrence: e.occurrence,
            component: *code,
            point: p.clone(),
            value: *v,
            g: e.g,
        })
        .collect();
    consume_endpoints(&expected, &candidate).unwrap();
    let mut rejected = 0;
    for i in 0..candidate.len() {
        for case in 0..6 {
            let mut c = candidate.clone();
            match case {
                0 => {
                    c.remove(i);
                }
                1 => c[i].value = c[i].value.add(F256::ONE),
                2 => c[i].point[0] = c[i].point[0].add(F256::ONE),
                3 => c[i].component ^= 1,
                4 => c[i].g = None,
                _ => {
                    let (a, b, s, l) = c[i].g.unwrap();
                    c[i].g = Some((a, b, s ^ 1, l));
                }
            }
            assert!(
                consume_endpoints(&expected, &c).is_err(),
                "accepted {scope} endpoint{i} control{case}"
            );
            rejected += 1;
        }
    }
    let mut duplicate = candidate.clone();
    duplicate.push(candidate[0].clone());
    assert!(consume_endpoints(&expected, &duplicate).is_err());
    rejected += 1;
    let mut alias = candidate.clone();
    alias[1].occurrence = alias[0].occurrence;
    assert!(consume_endpoints(&expected, &alias).is_err());
    rejected += 1;
    println!(
        "EXECUTABLE_CURRENT_ENDPOINT_PASS scope={scope} checked={} rejected={rejected}",
        candidate.len()
    );
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct CpuEvent {
    row: usize,
    kind: u8,
    a0: u64,
    a1: u64,
    result: u64,
    tape_value: u64,
    tape_len: u8,
    before: usize,
    after: usize,
}
fn consume_cpu(
    expected: &[CpuEvent],
    candidate: &[CpuEvent],
    seed: &[u8; 32],
    output: &[u8],
    random_access: bool,
    ecin_cpu_binding: bool,
) -> Result<(), String> {
    if !random_access {
        return Err("input sequentialization contradicts ECALL2".into());
    }
    if !ecin_cpu_binding {
        return Err("masked-off-read ECIN lacks CPU binding".into());
    }
    if expected != candidate {
        return Err("event identity differs from CPU source".into());
    }
    let mut counter = 0usize;
    for e in candidate {
        if e.before != counter {
            return Err("output prefix mismatch".into());
        }
        match e.kind {
            1 => {
                if e.result != 32 {
                    return Err("input length".into());
                }
            }
            2 => {
                let mut bytes = [0u8; 8];
                if e.a0 < 32 {
                    for j in 0..8.min(32 - e.a0 as usize) {
                        bytes[j] = seed[e.a0 as usize + j];
                    }
                }
                if e.result != u64::from_le_bytes(bytes) {
                    return Err("random-access read, OOB, or lane padding".into());
                }
            }
            3 => {
                if !(1..=8).contains(&e.a1) || e.tape_len as u64 != e.a1 || e.tape_value != e.a0 {
                    return Err("write source/length".into());
                }
                let next = counter
                    .checked_add(e.a1 as usize)
                    .ok_or("counter overflow")?;
                if next > output.len()
                    || output[counter..next] != e.a0.to_le_bytes()[..e.a1 as usize]
                {
                    return Err("sequential output bytes".into());
                }
                counter = next;
            }
            93 => {
                if e.a0 != 0 {
                    return Err("nonzero exit".into());
                }
            }
            _ => return Err("invalid ECALL".into()),
        }
        if e.after != counter {
            return Err("counter successor".into());
        }
    }
    if counter != output.len() {
        return Err("wrong final output length".into());
    }
    Ok(())
}
fn executable_cpu_controls(events: &[CpuEvent], seed: &[u8; 32], out: &[u8]) {
    consume_cpu(events, events, seed, out, true, true).unwrap();
    let offsets: Vec<_> = events
        .iter()
        .filter(|e| e.kind == 2)
        .map(|e| e.a0)
        .collect();
    assert!(offsets.windows(2).any(|w| w[1] < w[0]));
    assert!(
        offsets
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            < offsets.len()
    );
    assert!(consume_cpu(events, events, seed, out, false, true).is_err());
    assert!(consume_cpu(events, events, seed, out, true, false).is_err());
    let mut bad = events.to_vec();
    bad.iter_mut().find(|e| e.kind == 3).unwrap().before += 1;
    assert!(consume_cpu(events, &bad, seed, out, true, true).is_err());
    let mut badout = out.to_vec();
    badout[0] ^= 1;
    assert!(consume_cpu(events, events, seed, &badout, true, true).is_err());
    println!("EXECUTABLE_CPU_PASS random_access_rereads_and_backward=true sequential_output=true rejected=4; host/source scope only");
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct DesignFinal {
    id: String,
    point: Vec<F256>,
    value: F256,
    parent: Option<String>,
    rho_q: Option<F256>,
    required_g: bool,
    derived_label: bool,
}
fn consume_design(expected: &[DesignFinal], candidate: &[DesignFinal]) -> Result<(), String> {
    if expected.len() != candidate.len() {
        return Err("omitted A/match/mask final".into());
    }
    let mut names = std::collections::HashSet::new();
    for e in candidate {
        if !names.insert(e.id.clone()) {
            return Err("aliased DESIGN endpoint".into());
        }
        if e.derived_label {
            return Err("Derived label supplies no authentication".into());
        }
        if expected.iter().find(|x| x.id == e.id) != Some(e) {
            return Err("forged or different-point DESIGN endpoint".into());
        }
        if let Some(ref name) = e.parent {
            let a = candidate
                .iter()
                .find(|x| &x.id == name)
                .ok_or("missing A final")?;
            if !a.required_g || a.point != e.point {
                return Err("unbound/different-point A final".into());
            }
            if e.value != F256::ONE.add(e.rho_q.ok_or("missing rho_q")?).add(a.value) {
                return Err("affine final does not close".into());
            }
        } else if !e.required_g {
            return Err("mask/address lacks required common-G discharge".into());
        }
    }
    Ok(())
}
fn executable_design_controls(
    tt: &TapeTables,
    records: &[mvm::micro::StepRecord],
    seed: &[u8; 32],
    out: &[u8],
) {
    let lt = tt.log_t as usize;
    let mut ts = Transcript::new("DESIGN-executable-endpoints-v1");
    let mut expected = Vec::new();
    for (dir, a) in [("in", 5), ("out", tt.log_l2 as usize)] {
        let rho = fresh_point256(3 + a + 3 + lt, &mut ts);
        let p: Vec<_> = rho[3 + a + 3..]
            .iter()
            .chain(&rho[3 + a..3 + a + 3])
            .copied()
            .collect();
        let mut masks = msumcheck::BitTab::zeroed(1 << (lt + 3));
        let mut addresses: Vec<_> = (0..a)
            .map(|_| msumcheck::BitTab::zeroed(1 << (lt + 3)))
            .collect();
        for (u, r) in records.iter().enumerate() {
            for j in 0..8 {
                let (on, q) = if dir == "in" {
                    let off = r.rs2v;
                    let on = r.ecall_kind == 2 && off < 32 && j < 32 - off as usize;
                    (on, if on { off as usize + j } else { 0 })
                } else {
                    let on = j < r.tape_len as usize;
                    (on, if on { tt.f_off[u].0 as usize + j } else { 0 })
                };
                if on {
                    masks.set_bit(u + (j << lt));
                }
                for k in 0..a {
                    if q >> k & 1 != 0 {
                        addresses[k].set_bit(u + (j << lt));
                    }
                }
            }
        }
        expected.push(DesignFinal {
            id: format!("{dir}.mask"),
            point: p.clone(),
            value: mle(&masks, &p),
            parent: None,
            rho_q: None,
            required_g: true,
            derived_label: false,
        });
        for k in 0..a {
            let id = format!("{dir}.A{k}");
            let av = mle(&addresses[k], &p);
            expected.push(DesignFinal {
                id: id.clone(),
                point: p.clone(),
                value: av,
                parent: None,
                rho_q: None,
                required_g: true,
                derived_label: false,
            });
            expected.push(DesignFinal {
                id: format!("{dir}.match{k}"),
                point: p.clone(),
                value: F256::ONE.add(rho[3 + k]).add(av),
                parent: Some(id),
                rho_q: Some(rho[3 + k]),
                required_g: false,
                derived_label: false,
            });
        }
        // Public table evaluation uses q then b; no witness label can replace it.
        let pubpoint: Vec<_> = rho[3..3 + a].iter().chain(&rho[..3]).copied().collect();
        let bytes = if dir == "in" { seed.as_slice() } else { out };
        let value = q8_public_mle256(bytes, a as u32, &pubpoint);
        let mut changed = bytes.to_vec();
        changed[0] ^= 1;
        assert_ne!(value, q8_public_mle256(&changed, a as u32, &pubpoint));
    }
    consume_design(&expected, &expected).unwrap();
    let mut rejected = 0;
    for i in 0..expected.len() {
        for case in 0..5 {
            let mut c = expected.clone();
            match case {
                0 => {
                    c.remove(i);
                }
                1 => c[i].value = c[i].value.add(F256::ONE),
                2 => c[i].point[0] = c[i].point[0].add(F256::ONE),
                3 => c[i].derived_label = true,
                _ => {
                    c[i].required_g = !c[i].required_g;
                }
            }
            assert!(consume_design(&expected, &c).is_err());
            rejected += 1;
        }
    }
    println!("EXECUTABLE_DESIGN_AFFINE_PASS factors={} rejected={rejected}; required-G identities remain unallocated, production virtual binding OPEN",expected.len());
}
fn mle(tab: &msumcheck::BitTab, p: &[F256]) -> F256 {
    assert_eq!(tab.bits, 1usize << p.len());
    let mut v: Vec<_> = (0..tab.bits)
        .map(|i| F256::from_k(K(tab.bit(i) as u128)))
        .collect();
    let mut len = v.len();
    for &r in p {
        for j in 0..len / 2 {
            v[j] = v[2 * j].add(r.mul(v[2 * j].add(v[2 * j + 1])));
        }
        len /= 2;
    }
    v[0]
}
fn design_factors(
    tt: &TapeTables,
    records: &[mvm::micro::StepRecord],
    seed: &[u8; 32],
    output: &[u8],
) {
    let lt = tt.log_t as usize;
    let mut ts = Transcript::new("DESIGN-equation-endpoints-v1");
    for (direction, a) in [("in", 5), ("out", tt.log_l2 as usize)] {
        // Proposed b[3],q[a],j[3],t[n] order; each own table is t,j.
        let rho = fresh_point256(3 + a + 3 + lt, &mut ts);
        let rowlane: Vec<_> = rho[3 + a + 3..]
            .iter()
            .chain(&rho[3 + a..3 + a + 3])
            .copied()
            .collect();
        let mut mask = msumcheck::BitTab::zeroed(1 << (lt + 3));
        let mut address: Vec<_> = (0..a)
            .map(|_| msumcheck::BitTab::zeroed(1 << (lt + 3)))
            .collect();
        for (u, r) in records.iter().enumerate() {
            for j in 0..8usize {
                let (active, q) = if direction == "in" {
                    let off = r.rs2v;
                    let yes = r.ecall_kind == 2 && off < 32 && j < 32 - off as usize;
                    (yes, if yes { off as usize + j } else { 0 })
                } else {
                    let yes = j < (r.tape_len as usize);
                    (yes, if yes { tt.f_off[u].0 as usize + j } else { 0 })
                };
                if active {
                    mask.set_bit(u + (j << lt));
                }
                for k in 0..a {
                    if q >> k & 1 == 1 {
                        address[k].set_bit(u + (j << lt));
                    }
                }
            }
        }
        let v = mle(&mask, &rowlane);
        println!("{{\"type\":\"design\",\"id\":\"{direction}.mask\",\"kind\":\"committed\",\"point\":{},\"value\":\"{}\",\"root\":\"DESIGN-required-G\"}}",point(&rowlane),h(v));
        for k in 0..a {
            let av = mle(&address[k], &rowlane);
            let q = rho[3 + k];
            let mv = F256::ONE.add(q).add(av);
            println!("{{\"type\":\"design\",\"id\":\"{direction}.A{k}\",\"kind\":\"committed\",\"point\":{},\"value\":\"{}\",\"root\":\"DESIGN-required-G\"}}",point(&rowlane),h(av));
            println!("{{\"type\":\"design\",\"id\":\"{direction}.match{k}\",\"kind\":\"affine\",\"parent\":\"{direction}.A{k}\",\"parent_point\":{},\"point\":{},\"rho_q\":\"{}\",\"value\":\"{}\",\"equation\":\"match=1+rho_q+A\",\"root\":\"DESIGN-affine-closure\"}}",point(&rowlane),point(&rho),h(q),h(mv));
        }
        let public: Vec<_> = rho[3..3 + a].iter().chain(&rho[..3]).copied().collect();
        let val = q8_public_mle256(
            if direction == "in" {
                seed.as_slice()
            } else {
                output
            },
            a as u32,
            &public,
        );
        println!("{{\"type\":\"design\",\"id\":\"{direction}.public\",\"kind\":\"public\",\"point\":{},\"value\":\"{}\",\"root\":\"DESIGN-verifier-public-MLE\"}}",point(&public),h(val));
    }
}
fn cpu_equations(
    sys: &protocol3::VsSystem,
    records: &[mvm::micro::StepRecord],
    seed: &[u8; 32],
    layout: &marith::layout::Layout,
) {
    use marith::{r1cs, visa::alu_bits as ab};
    let cols = marith::cols::Cols::new(layout.clone());
    let zc = r1cs::ZCols::new(sys.a_rom, layout.total_cols());
    let s1 = marith::s1::build_s1(&cols, &marith::visa::MachineConfig::FULL, &zc);
    let s2 = marith::s2::build_s2(&cols, &marith::visa::MachineConfig::FULL, &zc);
    let a1 = cols.a(ab::EC_A1, 0);
    let refs1: Vec<_> = (0..64)
        .map(|i| {
            s1.mats
                .rows
                .iter()
                .filter(|r| {
                    r.a.iter()
                        .chain(&r.b)
                        .chain(&r.c)
                        .any(|&(c, _)| c == a1 + i)
                })
                .count()
        })
        .collect();
    let refs2: Vec<_> = (0..64)
        .map(|i| {
            s2.mats
                .rows
                .iter()
                .filter(|r| {
                    r.a.iter()
                        .chain(&r.b)
                        .chain(&r.c)
                        .any(|&(c, _)| c == a1 + i)
                })
                .count()
        })
        .collect();
    assert_eq!(&refs1[..4], &[1, 1, 1, 1]);
    assert!(refs1[4..].iter().all(|&n| n == 0) && refs2.iter().all(|&n| n == 0));
    println!("{{\"type\":\"dependency-gap\",\"name\":\"EC_A1-to-register11\",\"s1_column_references\":{refs1:?},\"s2_column_references\":{refs2:?},\"scope\":\"compiled matrices only; C3 register input ports and source references inspected separately\",\"required_owner_change\":\"authenticate full a1 against register11 and enforce 1..8 before virtual len discharge\"}}");
    let mut families = std::collections::BTreeMap::new();
    for e in s1.reg.entries() {
        if e.name.starts_with("ecall.")
            || e.name.starts_with("tape.")
            || e.name.starts_with("state.")
            || e.name.starts_with("tapeoh.")
        {
            let v = families
                .entry((e.name, e.identity))
                .or_insert((0, e.id, e.id));
            v.0 += 1;
            v.2 = e.id;
        }
    }
    for ((name, identity), (count, first, last)) in families {
        println!("{{\"type\":\"cpu-family\",\"name\":{name:?},\"equation\":{identity:?},\"count\":{count},\"first_id\":{first},\"last_id\":{last},\"root\":\"s1/W; specialized consumers required for virtual parents\"}}");
    }
    let x: Vec<u8> = seed
        .iter()
        .flat_map(|v| (0..8).map(move |b| (v >> b) & 1))
        .collect();
    let mut observed = None;
    for (u, r) in records.iter().enumerate() {
        if r.ecall_kind == 2 {
            continue;
        }
        let row: Vec<_> = (0..layout.total_cols() as usize)
            .map(|j| sys.w_rows.bit_padded(u, j))
            .collect();
        let mut bad = row.clone();
        let base = cols.a(ab::ECIN, 0) as usize;
        if bad[base..base + 64].iter().all(|&b| b == 0) {
            continue;
        }
        let z = r1cs::build_z(&row, &x);
        for check in &s1.mats.rows {
            r1cs::check_row(check, &z, &z).unwrap();
        }
        bad[base..base + 64].fill(0);
        let z = r1cs::build_z(&bad, &x);
        let violations: Vec<_> = s1
            .mats
            .rows
            .iter()
            .filter(|check| r1cs::check_row(check, &z, &z).is_err())
            .map(|r| r.id)
            .collect();
        assert!(!violations.is_empty());
        observed = Some((u, violations));
        break;
    }
    let (u, violations) = observed.expect("off-read nonzero ECIN calibration absent");
    println!("{{\"type\":\"equation-control\",\"name\":\"masked-off-read-ECIN\",\"row\":{u},\"constraint_violations\":{violations:?},\"scope\":\"compiled current s1 row; not a production virtual reduction\"}}");
}
#[derive(Clone)]
struct TapeParts {
    byte: Option<(Vec<F256>, F256)>,
    metadata: Vec<(Vec<F256>, F256)>,
    padding_zero: bool,
}
fn check_tape_parts(
    full_point: &[F256],
    full_value: F256,
    parts: &TapeParts,
) -> Result<(), String> {
    if full_point.len() < 7 || !parts.padding_zero {
        return Err("full Tape128 geometry/padding unbound".into());
    }
    let (bp, bv) = parts.byte.as_ref().ok_or("omitted Tape byte claim")?;
    let expected_byte: Vec<_> = full_point[..6]
        .iter()
        .chain(&full_point[7..])
        .copied()
        .collect();
    if bp != &expected_byte || parts.metadata.len() != 5 {
        return Err("wrong-point byte or omitted len/valid final".into());
    }
    let mut upper = F256::ZERO;
    for (i, (p, v)) in parts.metadata.iter().enumerate() {
        if p != &full_point[7..] {
            return Err("different-point len/valid final".into());
        }
        upper = upper.add(mpoly::eq_eval256(&full_point[..6], i as u64).mul(*v));
    }
    let v = F256::ONE
        .add(full_point[6])
        .mul(*bv)
        .add(full_point[6].mul(upper));
    if v != full_value {
        return Err("full byte/len/valid decomposition mismatch".into());
    }
    Ok(())
}
fn tape_decomposition(wb: &msumcheck::BitTab, lt: usize) {
    let mut ts = Transcript::new("DESIGN-full-Tape69-v1");
    let p = fresh_point256(lt + 7, &mut ts);
    let full = mle(wb, &p);
    let mut bt = msumcheck::BitTab::zeroed(1 << (lt + 6));
    let mut lengths: Vec<_> = (0..5).map(|_| msumcheck::BitTab::zeroed(1 << lt)).collect();
    for u in 0..1 << lt {
        for col in 0..64 {
            if wb.bit(col + (u << 7)) {
                bt.set_bit(col + (u << 6));
            }
        }
        for i in 0..5 {
            if wb.bit(64 + i + (u << 7)) {
                lengths[i].set_bit(u);
            }
        }
    }
    let bp: Vec<_> = p[..6].iter().chain(&p[7..]).copied().collect();
    let bytes = mle(&bt, &bp);
    let lv: Vec<_> = lengths.iter().map(|b| mle(b, &p[7..])).collect();
    let upper = lv.iter().enumerate().fold(F256::ZERO, |v, (i, &a)| {
        v.add(mpoly::eq_eval256(&p[..6], i as u64).mul(a))
    });
    assert_eq!(full, F256::ONE.add(p[6]).mul(bytes).add(p[6].mul(upper)));
    let parts = TapeParts {
        byte: Some((bp.clone(), bytes)),
        metadata: lv.iter().map(|&v| (p[7..].to_vec(), v)).collect(),
        padding_zero: true,
    };
    for u in 0..1 << lt {
        for c in 69..128 {
            assert!(!wb.bit(c + (u << 7)), "nonzero Tape128 padding");
        }
    }
    check_tape_parts(&p, full, &parts).unwrap();
    let mut rejected = 0;
    let mut bad = parts.clone();
    bad.byte = None;
    assert!(check_tape_parts(&p, full, &bad).is_err());
    rejected += 1;
    for i in 0..5 {
        let mut bad = parts.clone();
        bad.metadata.remove(i);
        assert!(check_tape_parts(&p, full, &bad).is_err());
        rejected += 1;
        let mut bad = parts.clone();
        bad.metadata[i].0[0] = bad.metadata[i].0[0].add(F256::ONE);
        assert!(check_tape_parts(&p, full, &bad).is_err());
        rejected += 1;
    }
    let mut bad = parts.clone();
    bad.padding_zero = false;
    assert!(check_tape_parts(&p, full, &bad).is_err());
    rejected += 1;
    println!("EXECUTABLE_TAPE128_PARTS_PASS byte64_len4_valid1=true padding69_to127_zero=true rejected={rejected}; equation/source scope");
    for i in 0..5 {
        let changed = upper.add(mpoly::eq_eval256(&p[..6], i as u64));
        assert_ne!(full, F256::ONE.add(p[6]).mul(bytes).add(p[6].mul(changed)));
    }
    println!("{{\"type\":\"tape-decomposition\",\"scope\":\"DESIGN virtual-consumer equation over actual W; current Tape remains direct\",\"full_point\":{},\"byte_point\":{},\"cycle_point\":{},\"full_value\":\"{}\",\"byte_value\":\"{}\",\"length_values\":{},\"valid_value\":\"{}\",\"padding_zero\":true,\"native_missing_metadata_controls\":5}}",point(&p),point(&bp),point(&p[7..]),h(full),h(bytes),point(&lv[..4]),h(lv[4]));
}
fn full_controls(args: &[String]) {
    use mprove::{audit, wire};
    let vk = wire::Vk::from_bytes(&fs::read(&args[2]).unwrap()).unwrap();
    let public = wire::PublicJson::from_json(&fs::read_to_string(&args[3]).unwrap()).unwrap();
    let input = audit::decode_hex64(&public.input_hex).unwrap();
    let output = audit::decode_hex(&public.output_hex).unwrap();
    let wire = fs::read(&args[4]).unwrap();
    c3::verify_c3_for_cycles(&vk, &input, &output, &wire, 256).unwrap();
    let proof = c3::c3_from_bytes(&wire).unwrap();
    let lt = proof.log2_t as usize;
    let lq = output.len().max(1).next_power_of_two().trailing_zeros();
    // Audit adapter replays the public preceding reductions. It does not implement a prover.
    let prefix = || {
        use marith::layout::SegId;
        use mprove::memwire256 as mw;
        let mut ts = Transcript::new(c3::C3_TRANSCRIPT);
        let cm: [u8; 32] = proof.mosaic_section[..32].try_into().unwrap();
        c3::bind_c3_statement(
            &mut ts,
            &vk,
            &input,
            &output,
            proof.log2_t,
            proof.retired,
            proof.requested_cycles,
            &cm,
        )
        .unwrap();
        protocol3::verify_vs(
            vk.log_rows_rom,
            proof.log2_t,
            &input,
            &protocol3::vs_proof_from_bytes(&proof.vs_section).unwrap(),
            &mut ts,
        )
        .unwrap();
        let regs = mw::TwistStageParams {
            a: mw::REGS_A,
            d: mw::REGS_D,
            n: lt,
            p: 2,
            log_words: 0,
            regs: true,
            inc_code: mw::AUX_INC_REGS,
            prior_row_low: false,
        };
        mw::twist_stage_verify(
            &mut ts,
            &regs,
            &[SegId::Rs1v.code(), SegId::Rs2v.code(), SegId::Rdv.code()],
            &mw::twist_stage_from_bytes(&proof.regs_section).unwrap(),
        )
        .unwrap();
        let ram = mw::TwistStageParams {
            a: mw::RAM_A,
            d: mw::RAM_D,
            n: lt,
            p: 1,
            log_words: vk.log_words_ram as usize,
            regs: false,
            inc_code: mw::AUX_INC_RAM,
            prior_row_low: false,
        };
        mw::twist_stage_verify(
            &mut ts,
            &ram,
            &[SegId::RamR.code(), SegId::RamWv.code()],
            &mw::twist_stage_from_bytes(&proof.ram_section).unwrap(),
        )
        .unwrap();
        ts
    };
    let program = mvm::elf::load(&fs::read(&args[5]).unwrap()).unwrap();
    let sys = protocol3::build_vs(&program, &input, 256).unwrap();
    assert_eq!(sys.log_t, proof.log2_t);
    let layout = marith::layout::Layout::new(sys.a_rom, 30, sys.log_t);
    let code = marith::layout::SegId::Tape.code();
    let tape = layout
        .segs
        .iter()
        .find(|s| s.id == marith::layout::SegId::Tape)
        .unwrap();
    let alloc = tape.alloc.trailing_zeros() as usize;
    let tt = build_tape_tables(&sys.w_rows, tape.base as usize, &output, sys.log_t).unwrap();
    let lens = tape_component_lens(sys.log_t, lq);
    let mut wb = msumcheck::BitTab::zeroed((1 << alloc) * (1 << lt));
    for i in 0..wb.bits {
        if sys
            .w_rows
            .bit_padded(i >> alloc, tape.base as usize + (i & ((1 << alloc) - 1)))
            == 1
        {
            wb.set_bit(i);
        }
    }
    let expected = |c: u32, p: &[F256]| {
        if c == code {
            mle(&wb, p)
        } else {
            let i = lens
                .iter()
                .position(|&(cc, ll)| cc == c && ll == p.len())
                .unwrap();
            mle(&tt.bits[i], p)
        }
    };
    let tapeproof = tape_stage_from_bytes(&proof.tape_section).unwrap();
    let cv = verify_tape(
        sys.log_t,
        lq,
        output.len(),
        code,
        alloc,
        &output,
        &tapeproof,
        &mut prefix(),
    )
    .unwrap();
    let (ml, codes, _) = pcs::mosaic_layout_for(
        sys.a_rom,
        sys.log_t,
        &c3::stage_extra_lens(sys.log_t, lq, sys.a_rom),
    )
    .unwrap();
    let st = TapeStage::new(sys.log_t, lq, output.len());
    let kinds = tape_sc_kinds(&st, alloc, code);
    let mut replay = prefix();
    let mut index = 0;
    for (s, sc) in tapeproof.scs.iter().enumerate() {
        let tabs = tape_sc_tabs(s, &st, alloc, output.len(), &mut replay);
        let (rho, cls) = sc_verify(
            &kinds[s],
            tape_sc_num_vars(s, &st, alloc),
            0,
            F256::ZERO,
            dom::TWIST,
            &tabs,
            sc,
            &mut replay,
            None,
        )
        .unwrap();
        let mut ci = 0;
        for (pr, prod) in kinds[s].iter().enumerate() {
            for (f, k) in prod.iter().enumerate() {
                if let FacKind::Base(c, pos) = k {
                    let (cc, pt, v) = &cls[ci];
                    assert_eq!(cc, c);
                    assert_eq!(*v, expected(*c, pt));
                    assert_eq!(cv[index], cls[ci]);
                    let mi = codes
                        .iter()
                        .enumerate()
                        .find(|&(i, cc)| *cc == *c && ml.log_len(i) == pt.len())
                        .unwrap()
                        .0;
                    println!("{{\"type\":\"c3-leaf\",\"id\":\"c3.sc{s}.p{pr}.f{f}\",\"index\":{index},\"component\":{c},\"positions\":{pos:?},\"rho\":{},\"point\":{},\"value\":\"{}\",\"source_mle\":\"{}\",\"g_component\":{mi},\"g_log_len\":{},\"g_suffix\":{},\"g_suffix_len\":{},\"root\":\"W/G\"}}",point(&rho),point(pt),h(*v),h(expected(*c,pt)),ml.log_len(mi),ml.suffix(mi),ml.suffix_len(mi));
                    index += 1;
                    ci += 1;
                }
            }
        }
    }
    for (j, (c, pt, v)) in cv[index..].iter().enumerate() {
        assert_eq!(*v, expected(*c, pt));
        let mi = codes
            .iter()
            .enumerate()
            .find(|&(i, cc)| *cc == *c && ml.log_len(i) == pt.len())
            .unwrap()
            .0;
        println!("{{\"type\":\"c3-direct\",\"id\":\"c3.direct{j}\",\"component\":{c},\"point\":{},\"value\":\"{}\",\"source_mle\":\"{}\",\"g_component\":{mi},\"g_log_len\":{},\"g_suffix\":{},\"g_suffix_len\":{},\"root\":\"W/G\"}}",point(pt),h(*v),h(expected(*c,pt)),ml.log_len(mi),ml.suffix(mi),ml.suffix_len(mi));
    }
    println!("{{\"type\":\"c3-summary\",\"retired\":{},\"log_t\":{},\"source_mle_checks\":{},\"source\":\"actual full proof transcript; VS/Regs/RAM prefix replay\"}}",proof.retired,proof.log2_t,cv.len());
    executable_endpoint_controls("actual-joint-v5-C3", &cv, &expected, &ml, &codes);
    let mut bad = c3::c3_from_bytes(&wire).unwrap();
    let mut tape = tape_stage_from_bytes(&bad.tape_section).unwrap();
    tape.d4 = tape.d4.add(F256::ONE);
    bad.tape_section = tape_stage_to_bytes(&tape);
    let err =
        c3::verify_c3_for_cycles(&vk, &input, &output, &c3::c3_to_bytes(&bad), 256).unwrap_err();
    assert!(err.contains("mosaic"), "D4 must reach common PCS: {err}");
    println!("FULL C3 D4 REJECT VIA COMMON PCS: {err}");
}
fn main() {
    let args: Vec<_> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("--ecout-repair") {
        ecout_repair_gate(&args[2], false);
        return;
    }
    if args.get(1).map(String::as_str) == Some("--ecout-repair-exhaustive") {
        ecout_repair_gate(&args[2], true);
        return;
    }
    assert_eq!(
        c3::C3_TRANSCRIPT,
        "magnetar-m3-c3-requested-cycles-tape-f256-totalpcs-terminal-v5"
    );
    if args[1] == "--require-production-virtual" {
        eprintln!("REJECT: proposed virtual endpoints lack production CPU/G bindings; DESIGN only");
        std::process::exit(2);
    }
    if args[1] == "--full-controls" {
        full_controls(&args);
        return;
    }
    let seed = core::array::from_fn(|i| i as u8);
    let p = mvm::elf::load(&fs::read(&args[1]).unwrap()).unwrap();
    let exp = mvm::virt::expand(&p).unwrap();
    let mut records = Vec::new();
    let mut before = [0u64; 32];
    before[2] = mvm::abi::SP_INIT as u64;
    let mut out_before = 0;
    let mut reads = 0;
    let mut writes = 0;
    let mut events = Vec::new();
    let end=mvm::micro::run_micro_trace(&p,&exp,seed,256,&mut |r,s|{
        if r.row.class==mvm::rom::class_lane::ECALL {
            events.push(CpuEvent{row:records.len(),kind:r.ecall_kind,a0:before[10],a1:before[11],result:s.x[10],tape_value:r.tape_val,tape_len:r.tape_len,before:out_before,after:s.output.len()});
            println!("{{\"type\":\"cpu\",\"row\":{},\"kind\":{},\"a0\":{},\"a1\":{},\"rs1v\":{},\"rs2v\":{},\"result\":{},\"tape_val\":{},\"tape_len\":{},\"counter_before\":{},\"counter_after\":{}}}",records.len(),r.ecall_kind,before[10],before[11],r.rs1v,r.rs2v,s.x[10],r.tape_val,r.tape_len,out_before,s.output.len());
            if r.ecall_kind==2 {reads+=1;} if r.ecall_kind==3 {writes+=1;}
        }
        before.copy_from_slice(s.x);out_before=s.output.len();records.push(r.clone());
    }).unwrap();
    let (retired, out) = match end {
        mvm::micro::MicroEnd::Halted {
            retired, output, ..
        } => (retired, output),
        _ => panic!("not halted"),
    };
    executable_cpu_controls(&events, &seed, &out);
    let sys = protocol3::build_vs_with_records(&p, &records, &seed).unwrap();
    let layout = marith::layout::Layout::new(sys.a_rom, 30, sys.log_t);
    let tape = layout
        .segs
        .iter()
        .find(|s| s.id == marith::layout::SegId::Tape)
        .unwrap();
    let alloc = tape.alloc.trailing_zeros() as usize;
    let lt = sys.log_t as usize;
    let code = marith::layout::SegId::Tape.code();
    let tt = build_tape_tables(&sys.w_rows, tape.base as usize, &out, sys.log_t).unwrap();
    cpu_equations(&sys, &records, &seed, &layout);
    design_factors(&tt, &records, &seed, &out);
    executable_design_controls(&tt, &records, &seed, &out);
    let mut wb = msumcheck::BitTab::zeroed((1 << alloc) * (1 << lt));
    for i in 0..wb.bits {
        if sys
            .w_rows
            .bit_padded(i >> alloc, tape.base as usize + (i & ((1 << alloc) - 1)))
            == 1
        {
            wb.set_bit(i);
        }
    }
    let wb = Arc::new(wb);
    let mut ts = Transcript::new("independent-endpoint-audit-v1");
    tape_decomposition(&wb, lt);
    let (proof, cp) = prove_tape(&tt, code, alloc, &wb, &mut ts).unwrap();
    let mut tv = Transcript::new("independent-endpoint-audit-v1");
    let cv = verify_tape(
        sys.log_t, tt.log_l2, tt.out_len, code, alloc, &out, &proof, &mut tv,
    )
    .unwrap();
    assert_eq!(cp, cv, "actual producer and verifier endpoints differ");
    assert_eq!(ts.challenge_field256(999), tv.challenge_field256(999));
    fs::write(&args[2], tape_stage_to_bytes(&proof)).unwrap();
    let extra = c3::stage_extra_lens(sys.log_t, tt.log_l2, sys.a_rom);
    let (ml, codes, _) = pcs::mosaic_layout_for(sys.a_rom, sys.log_t, &extra).unwrap();
    let lens = tape_component_lens(sys.log_t, tt.log_l2);
    let expected = |c: u32, p: &[F256]| -> F256 {
        if c == code {
            mle(&wb, p)
        } else {
            let i = lens
                .iter()
                .position(|&(cc, ll)| cc == c && ll == p.len())
                .unwrap();
            mle(&tt.bits[i], p)
        }
    };
    let st = TapeStage::new(sys.log_t, tt.log_l2, tt.out_len);
    let kinds = tape_sc_kinds(&st, alloc, code);
    let mut replay = Transcript::new("independent-endpoint-audit-v1");
    let mut index = 0;
    let mut publics = 0;
    for (s, sc) in proof.scs.iter().enumerate() {
        let tabs = tape_sc_tabs(s, &st, alloc, tt.out_len, &mut replay);
        let (rho, cls) = sc_verify(
            &kinds[s],
            tape_sc_num_vars(s, &st, alloc),
            0,
            F256::ZERO,
            dom::TWIST,
            &tabs,
            sc,
            &mut replay,
            None,
        )
        .unwrap();
        let mut flat = 0;
        let mut pi = 0;
        let mut ci = 0;
        for (pr, prod) in kinds[s].iter().enumerate() {
            for (f, k) in prod.iter().enumerate() {
                match k {
                    FacKind::Base(c, pos) => {
                        let pt: Vec<_> = pos.iter().map(|&i| rho[i]).collect();
                        let value = sc.finals[flat];
                        assert_eq!(cls[ci], (*c, pt.clone(), value));
                        assert_eq!(cv[index], cls[ci]);
                        assert_eq!(value, expected(*c, &pt), "direct source table mismatch");
                        let mi = codes
                            .iter()
                            .enumerate()
                            .find(|&(i, cc)| *cc == *c && ml.log_len(i) == pt.len())
                            .unwrap()
                            .0;
                        println!("{{\"type\":\"leaf\",\"id\":\"sc{s}.p{pr}.f{f}\",\"index\":{index},\"stage\":{s},\"product\":{pr},\"factor\":{f},\"component\":{c},\"positions\":{pos:?},\"rho\":{},\"point\":{},\"value\":\"{}\",\"source_mle\":\"{}\",\"g_component\":{mi},\"g_log_len\":{},\"g_suffix\":{},\"g_suffix_len\":{},\"root\":\"W/G\"}}",point(&rho),point(&pt),h(value),h(expected(*c,&pt)),ml.log_len(mi),ml.suffix(mi),ml.suffix_len(mi));
                        index += 1;
                        ci += 1;
                    }
                    FacKind::Public => {
                        let value = tabs[pi].eval(&rho);
                        assert_eq!(value, sc.finals[flat]);
                        println!("{{\"type\":\"public\",\"id\":\"sc{s}.p{pr}.f{f}\",\"stage\":{s},\"public_index\":{pi},\"rho\":{},\"value\":\"{}\",\"root\":\"verifier-public-evaluation\"}}",point(&rho),h(value));
                        pi += 1;
                        publics += 1;
                    }
                    _ => panic!("unregistered Derived/ROM endpoint in current tape"),
                }
                flat += 1;
            }
        }
    }
    for (j, (c, pt, v)) in cv[index..].iter().enumerate() {
        assert_eq!(*v, expected(*c, pt));
        let mi = codes
            .iter()
            .enumerate()
            .find(|&(i, cc)| *cc == *c && ml.log_len(i) == pt.len())
            .unwrap()
            .0;
        println!("{{\"type\":\"direct\",\"id\":\"direct{j}\",\"index\":{},\"component\":{c},\"point\":{},\"value\":\"{}\",\"source_mle\":\"{}\",\"g_component\":{mi},\"g_log_len\":{},\"g_suffix\":{},\"g_suffix_len\":{},\"root\":\"W/G\"}}",index+j,point(pt),h(*v),h(expected(*c,pt)),ml.log_len(mi),ml.suffix(mi),ml.suffix_len(mi));
    }
    executable_endpoint_controls("padded-stage", &cv, &expected, &ml, &codes);
    let mut rejects = 0;
    for which in 0..3 {
        let mut bad = tape_stage_from_bytes(&tape_stage_to_bytes(&proof)).unwrap();
        match which {
            0 => bad.scs[0].rounds[0][0] = bad.scs[0].rounds[0][0].add(F256::ONE),
            1 => {
                bad.scs[0].finals.pop();
            }
            _ => bad.scs[0].finals[0] = bad.scs[0].finals[0].add(F256::ONE),
        }
        assert!(verify_tape(
            sys.log_t,
            tt.log_l2,
            tt.out_len,
            code,
            alloc,
            &out,
            &bad,
            &mut Transcript::new("independent-endpoint-audit-v1")
        )
        .is_err());
        rejects += 1;
    }
    // D4 has no local semantic validation; PCS must authenticate BOTH paired claims.
    let mut changed = tape_stage_from_bytes(&tape_stage_to_bytes(&proof)).unwrap();
    changed.d4 = changed.d4.add(F256::ONE);
    let changed = verify_tape(
        sys.log_t,
        tt.log_l2,
        tt.out_len,
        code,
        alloc,
        &out,
        &changed,
        &mut Transcript::new("independent-endpoint-audit-v1"),
    )
    .unwrap();
    assert_eq!(changed.len(), cv.len());
    assert!(changed.iter().any(|(c, p, v)| *v != expected(*c, p)));
    println!("{{\"type\":\"summary\",\"retired\":{retired},\"virtual_rows\":{},\"log_t\":{},\"log_l2\":{},\"a_rom\":{},\"reads\":{reads},\"writes\":{writes},\"output_hex\":\"{}\",\"base_occurrences\":{index},\"direct\":{},\"public_finals\":{publics},\"native_local_rejections\":{rejects},\"d4_local_accept_requires_pcs\":true,\"source_mle_checks\":{},\"wire_bytes\":{}}}",records.len(),sys.log_t,tt.log_l2,sys.a_rom,out.iter().map(|b|format!("{b:02x}")).collect::<String>(),cv.len()-index,cv.len(),tape_stage_to_bytes(&proof).len());
    eprintln!("CURRENT ENDPOINT SOURCE/MLE PASS");
}

/// Native integration of the new CPU relation and fixed read into ONE early G.
/// It uses existing register/VS/Mosaic/ring/PCS implementations unchanged.
/// Root still owns the production C3 section and explicit-index PCS hook.
fn ecout_repair_gate(elf_path: &str, exhaustive: bool) {
    use mprove::memwire256 as mw;
    let seed = core::array::from_fn(|i| i as u8);
    let program = mvm::elf::load(&fs::read(elf_path).unwrap()).unwrap();
    let expansion = mvm::virt::expand(&program).unwrap();
    let (records, output) = protocol3::run_guest_with_end(&program, &expansion, seed, 256).unwrap();
    let sys = protocol3::build_vs_with_records(&program, &records, &seed).unwrap();
    let l = marith::layout::Layout::new(sys.a_rom, 30, sys.log_t);
    let cols = marith::cols::Cols::new(l.clone());
    let zc = marith::r1cs::ZCols::new(sys.a_rom, l.total_cols());
    let mut s1 = marith::s1::build_s1(&cols, &marith::visa::MachineConfig::FULL, &zc);
    let mut incomplete = marith::s1::build_s1(&cols, &marith::visa::MachineConfig::FULL, &zc);
    incomplete.reg = marith::constraints::ConstraintRegistry::new();
    assert!(ecout_constraints::extend_s1(&mut incomplete, &cols, &zc).is_err());
    let wrong_z = marith::r1cs::ZCols::new(sys.a_rom, l.total_cols() + 1);
    assert!(ecout_constraints::extend_s1(&mut s1, &cols, &wrong_z).is_err());
    let old_rows = s1.mats.rows.len();
    ecout_constraints::extend_s1(&mut s1, &cols, &zc).unwrap();
    assert_eq!(s1.mats.rows.len() - old_rows, 61);
    assert!(ecout_constraints::extend_s1(&mut s1, &cols, &zc).is_err());
    let xbits: Vec<u8> = seed
        .iter()
        .flat_map(|v| (0..8).map(move |i| (v >> i) & 1))
        .collect();
    let write_row = records.iter().position(|r| r.ecall_kind == 3);
    let honest_row: Vec<_> = (0..l.total_cols() as usize)
        .map(|c| sys.w_rows.bit_padded(write_row.unwrap_or(0), c))
        .collect();
    let z = marith::r1cs::build_z(&honest_row, &xbits);
    assert!(s1
        .mats
        .rows
        .iter()
        .all(|r| marith::r1cs::check_row(r, &z, &z).is_ok()));
    let emit = cols
        .fl(marith::layout::flags_bits::ECALL_OH + marith::visa::ecall_kind::WRITE_OUTPUT)
        as usize;
    let mut byte_rejections = 0;
    if write_row.is_some() {
        assert_eq!(honest_row[emit], 1);
        for column in [
            cols.tape_byte(0, 0),
            cols.tape_byte(7, 0),
            cols.tape_len(0),
            cols.tape_valid(),
        ] {
            let mut row = honest_row.clone();
            row[column as usize] ^= 1;
            let z = marith::r1cs::build_z(&row, &xbits);
            assert!(s1
                .mats
                .rows
                .iter()
                .any(|r| marith::r1cs::check_row(r, &z, &z).is_err()));
            byte_rejections += 1;
        }
    }
    // Isolated new-row range gates: no accepted false proof is constructed.
    let mut range_row = honest_row.clone();
    range_row[emit] = 1;
    for value in [0, 9, 15, 16, 1u64 << 63, u64::MAX] {
        let mut row = range_row.clone();
        for bit in 0..64 {
            row[cols.a(marith::visa::alu_bits::EC_A1, bit) as usize] = ((value >> bit) & 1) as u8;
        }
        let nibble = value & 15;
        for i in 0..8 {
            row[cols.a(marith::visa::alu_bits::TAPEOH, i) as usize] =
                (nibble == i as u64 + 1) as u8;
        }
        let z = marith::r1cs::build_z(&row, &xbits);
        assert!(s1.mats.rows[old_rows..]
            .iter()
            .any(|r| marith::r1cs::check_row(r, &z, &z).is_err()));
    }
    for value in 1u64..=8 {
        let mut row = range_row.clone();
        for bit in 0..64 {
            row[cols.a(marith::visa::alu_bits::EC_A1, bit) as usize] = ((value >> bit) & 1) as u8;
        }
        for i in 0..8 {
            row[cols.a(marith::visa::alu_bits::TAPEOH, i) as usize] = (value == i as u64 + 1) as u8;
        }
        let z = marith::r1cs::build_z(&row, &xbits);
        assert!(s1.mats.rows[old_rows..]
            .iter()
            .all(|r| marith::r1cs::check_row(r, &z, &z).is_ok()));
    }
    let bin = protocol3::convert_marith(&protocol3::widen_s1(&s1.mats), &zc).unwrap();
    let dual = mspartan::DualRelations::new(
        mspartan::SimdR1cs::new(bin, sys.log_t as usize).unwrap(),
        sys.dual.fld.clone(),
    )
    .unwrap();
    let regs = mw::build_mem_witness(&records, sys.log_t).regs;
    let params = mw::TwistStageParams {
        a: mw::REGS_A,
        d: mw::REGS_D,
        n: sys.log_t as usize,
        p: 2,
        log_words: 0,
        regs: true,
        inc_code: mw::AUX_INC_REGS,
        prior_row_low: false,
    };
    let aux = mw::build_twist_aux(&regs, &params);
    let extra_lens: Vec<_> = aux
        .iter()
        .map(|(c, b)| (*c, b.bits.trailing_zeros() as usize))
        .collect();
    let (ml, codes, g_log) = pcs::mosaic_layout_for(sys.a_rom, sys.log_t, &extra_lens).unwrap();
    let extras = aux
        .iter()
        .map(|(c, b)| (*c, pcs::ExtraTab::Packed(b.clone())))
        .collect();
    let (g, built_codes) =
        pcs::build_g_direct(&sys.w_rows, sys.a_rom, sys.log_t, extras, &ml).unwrap();
    assert_eq!(built_codes, codes);
    let lig_params = mpcs::params::params_for_log_len((g_log - 7) as u32);
    let (cm_g, matrix) = mpcs::commit::commit(&g, &lig_params);
    let start = || {
        let mut t = Transcript::new("ECOUT-repair-integration-v1");
        t.absorb_bytes(dom::PCS, &cm_g);
        t.absorb_bytes(dom::VSO, &seed);
        t.absorb_u32(dom::VSO, sys.a_rom);
        t.absorb_u32(dom::VSO, sys.log_t);
        t.absorb_u32(dom::VSO, 61);
        t
    };
    let mut tp = start();
    let mut tv = start();
    let vs =
        mspartan::virtual_spartan_prove(&dual, &sys.seg, &mut tp, &sys.w_rows, &sys.x).unwrap();
    let vs_claims =
        mspartan::virtual_spartan_verify(&dual, &sys.seg, &mut tv, &sys.x, &vs).unwrap();
    let reg_codes = vec![
        marith::layout::SegId::Rs1v.code(),
        marith::layout::SegId::Rs2v.code(),
        marith::layout::SegId::Rdv.code(),
    ];
    let reg_proof = mw::twist_stage_prove(&mut tp, &regs, &params, &[], reg_codes.clone());
    let reg_claims =
        mw::twist_stage_verify(&mut tv, &params, &reg_codes, &reg_proof.proof).unwrap();
    let (read, pending_p) =
        ecout_third_read::prove(&mut tp, &cm_g, &l, &sys.w_rows, &aux, &ml, &codes).unwrap();
    let wire = ecout_third_read::to_bytes(&read, sys.log_t as usize).unwrap();
    let decoded = ecout_third_read::from_bytes(&wire, sys.log_t as usize).unwrap();
    let pending = ecout_third_read::verify(&mut tv, &cm_g, &l, &ml, &codes, &decoded).unwrap();
    assert_eq!(pending.leaves, pending_p.leaves);
    assert_eq!(pending.leaves.len(), 67);
    assert_eq!(pending.cm_g, cm_g);
    assert_eq!(pending.cycle_point, pending_p.cycle_point);
    assert_eq!(pending.bit_point, pending_p.bit_point);
    assert_eq!(pending.history_point, pending_p.history_point);
    // Compact exact-point registry: fixed column/address prefix plus named suffix.
    let leaf_registry = pending.leaves.iter().enumerate().map(|(i, leaf)| {
        let (prefix, suffix) = if i == 66 {
            ("\"q\"".to_owned(), "rho")
        } else {
            let width = leaf.point.len() - sys.log_t as usize;
            let bits: Vec<_> = leaf.point[..width].iter().map(|x| {
                assert!(x.hi.0 == 0 && x.lo.0 <= 1);
                x.lo.0.to_string()
            }).collect();
            (format!("[{}]", bits.join(",")), if i < 64 { "r" } else { "rho" })
        };
        format!("{{\"occurrence\":{i},\"component\":{},\"code\":{},\"prefix\":{prefix},\"suffix\":\"{suffix}\",\"value\":\"{}\"}}", leaf.component, leaf.code, h(leaf.value))
    }).collect::<Vec<_>>().join(",");
    println!("ECOUT_LEAF_REGISTRY {{\"n\":{},\"a_rom\":{},\"a_ram\":30,\"cm_g\":\"{}\",\"r\":{},\"q\":{},\"rho\":{},\"leaves\":[{leaf_registry}]}}", sys.log_t, sys.a_rom, cm_g.iter().map(|b| format!("{b:02x}")).collect::<String>(), point(&pending.cycle_point), point(&pending.bit_point), point(&pending.history_point));
    assert_eq!(
        tp.challenge_field256(dom::MOSAIC),
        tv.challenge_field256(dom::MOSAIC)
    );
    let comp_lens: Vec<_> = (0..ml.n_components()).map(|i| ml.log_len(i)).collect();
    let mut claims =
        pcs::vs_claims_to_components(&codes, &comp_lens, sys.log_t, &vs_claims).unwrap();
    for c in reg_claims {
        let hit: Vec<_> = codes
            .iter()
            .enumerate()
            .filter(|&(i, x)| *x == c.code && ml.log_len(i) == c.point.len())
            .map(|(i, _)| i)
            .collect();
        assert_eq!(hit.len(), 1);
        claims.push((hit[0], c.point, c.value));
    }
    let offset = claims.len();
    claims.extend(pending.component_claims());
    let absorb = |t: &mut Transcript, claims: &[(usize, Vec<F256>, F256)]| {
        t.absorb_u32(dom::MOSAIC, claims.len() as u32);
        for (i, p, v) in claims {
            t.absorb_u32(dom::MOSAIC, *i as u32);
            t.absorb_u32(dom::MOSAIC, p.len() as u32);
            for &x in p {
                t.absorb_field256(dom::MOSAIC, x);
            }
            t.absorb_field256(dom::MOSAIC, *v);
        }
    };
    absorb(&mut tp, &claims);
    absorb(&mut tv, &claims);
    let batch = mpcs::mosaic::prove_batch_packed(&mut tp, &ml, &g, &claims);
    let rg =
        mpcs::mosaic::verify_batch(&mut tv, &ml, &claims, &batch.round_msgs, batch.v_G).unwrap();
    assert_eq!(rg, batch.r_G);
    let (rs, re, ve) =
        mpcs::ringswitch::prove_ringswitch_with_eval_packed(&mut tp, &g, &batch.r_G, batch.v_G);
    let (rv, vv) = mpcs::ringswitch::check_ringswitch(&mut tv, &rg, batch.v_G, &rs).unwrap();
    assert_eq!((rv.clone(), vv), (re.clone(), ve));
    let mut prover = mpcs::evalarg::LigeritoProver::with_matrix(lig_params.clone(), g, matrix);
    let opening = prover.open(&mut tp, &re, ve);
    assert!(mpcs::evalarg::verify(
        &lig_params,
        &cm_g,
        &rv,
        vv,
        &opening,
        &mut tv
    ));
    let prefix = || {
        let mut t = start();
        mspartan::virtual_spartan_verify(&dual, &sys.seg, &mut t, &sys.x, &vs).unwrap();
        mw::twist_stage_verify(&mut t, &params, &reg_codes, &reg_proof.proof).unwrap();
        t
    };
    let mut rejections = 0;
    for case in 0..5 {
        let mut bad = decoded.clone();
        match case {
            0 => bad.a1_values[63] = bad.a1_values[63].add(F256::ONE),
            1 => bad.a1_values.pop().map(|_| ()).unwrap(),
            2 => bad.sumcheck.rounds[0][0] = bad.sumcheck.rounds[0][0].add(F256::ONE),
            3 => bad.sumcheck.finals[0] = bad.sumcheck.finals[0].add(F256::ONE),
            _ => {
                bad.sumcheck.finals.pop();
            }
        }
        assert!(ecout_third_read::verify(&mut prefix(), &cm_g, &l, &ml, &codes, &bad).is_err());
        rejections += 1;
    }
    for len in [0, 7, wire.len() - 1, wire.len() + 1] {
        let mut bad = wire.clone();
        bad.resize(len, 0);
        assert!(ecout_third_read::from_bytes(&bad, sys.log_t as usize).is_err());
        rejections += 1;
    }
    let mut wrong_root = cm_g;
    wrong_root[0] ^= 1;
    assert!(
        ecout_third_read::verify(&mut prefix(), &wrong_root, &l, &ml, &codes, &decoded).is_err()
    );
    rejections += 1;
    // Replayed genuine reduction prefix; altered G claim must fail the common batch.
    for case in 0..4 {
        let mut c = claims.clone();
        match case {
            0 => c[offset].2 = c[offset].2.add(F256::ONE),
            1 => c[offset].1[0] = c[offset].1[0].add(F256::ONE),
            2 => {
                c.remove(offset);
            }
            _ => {
                let old = c[offset].0;
                let alias = codes
                    .iter()
                    .enumerate()
                    .find(|&(i, x)| {
                        i != old && *x == codes[old] && ml.log_len(i) == ml.log_len(old)
                    })
                    .unwrap()
                    .0;
                c[offset].0 = alias;
            }
        }
        let mut t = prefix();
        ecout_third_read::verify(&mut t, &cm_g, &l, &ml, &codes, &decoded).unwrap();
        t.challenge_field256(dom::MOSAIC);
        absorb(&mut t, &c);
        assert!(mpcs::mosaic::verify_batch(&mut t, &ml, &c, &batch.round_msgs, batch.v_G).is_err());
        rejections += 1;
    }
    if exhaustive {
        // Each verifier-produced occurrence is a mandatory common-G endpoint.
        // Reuse the genuine proof; every altered claim inventory must reject.
        for leaf in 0..67 {
            for mutation in 0..3 {
                let mut bad = claims.clone();
                match mutation {
                    0 => {
                        bad.remove(offset + leaf);
                    }
                    1 => bad[offset + leaf].2 = bad[offset + leaf].2.add(F256::ONE),
                    _ => {
                        let last = bad[offset + leaf].1.len() - 1;
                        bad[offset + leaf].1[last] = bad[offset + leaf].1[last].add(F256::ONE);
                    }
                }
                let mut t = prefix();
                ecout_third_read::verify(&mut t, &cm_g, &l, &ml, &codes, &decoded).unwrap();
                t.challenge_field256(dom::MOSAIC);
                absorb(&mut t, &bad);
                assert!(
                    mpcs::mosaic::verify_batch(&mut t, &ml, &bad, &batch.round_msgs, batch.v_G)
                        .is_err(),
                    "accepted altered ECOUT occurrence {leaf}/{mutation}"
                );
            }
        }
        // A prover supplied EC_A1 value on a non-output row must still equal
        // the register's pre-state. Test the reduction's rejection directly;
        // no altered witness is ever accepted as a complete proof.
        let off_write = records.iter().position(|row| row.ecall_kind != 3).unwrap();
        let mut rows: Vec<Vec<u8>> = (0..sys.w_rows.rows())
            .map(|u| {
                (0..sys.w_rows.w_vars())
                    .map(|c| sys.w_rows.bit(u, c))
                    .collect()
            })
            .collect();
        rows[off_write][cols.a(marith::visa::alu_bits::EC_A1, 63) as usize] ^= 1;
        let bad_w = mspartan::WitnessBits::from_bits(&rows, sys.w_rows.w_vars());
        let (forged, _) =
            ecout_third_read::prove(&mut prefix(), &cm_g, &l, &bad_w, &aux, &ml, &codes).unwrap();
        assert!(ecout_third_read::verify(&mut prefix(), &cm_g, &l, &ml, &codes, &forged).is_err());
        println!("ECOUT_ALL_LEAVES_PASS missing=67 different_point=67 forged_value=67 offwrite_cpu_substitution=1 accepted_false_proofs=0");
    }
    let retired = records.iter().find(|r| r.halted).unwrap().retired;
    let plain = mvm::interp::run(&program, seed, 256).unwrap();
    assert_eq!(plain.cycles(), retired as u64);
    assert_eq!(plain.output(), output);
    println!("ECOUT_REPAIR_CRYPTO_PASS retired={retired} virtual_rows={} output_bytes={} added_r1cs=61 authenticated_a1_leaves=64 register_leaves=3 rejected={rejections} wire={}B one_early_G=true; root C3 activation OPEN security0/120",records.len(),output.len(),wire.len());
    println!("ECOUT_RANGE_BYTE_PASS valid_lengths=8 invalid_lengths=6 rejected_byte_len_valid={byte_rejections} construction_guards=3 strict_retired_equal=true");
}
