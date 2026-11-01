//! Memory-owner composition with a DIRECT-ONLY early witness mosaic and
//! one real, terminal-bound total PCS over witness and sparse RAM0.
//! The bytecode metadata sequence is public in this relation fixture;
//! C3 must instead pass those residuals to the owning Shout reduction.
use marith::{
    cols::Cols,
    layout::{flags_bits, Layout, SegId},
    trace::PackedBits,
    visa::{alu_bits, class},
};
use mfield::{tower256::F256 as F, K};
use mhash::{dom, Transcript};
use mmem::twist::TwistTrace;
use mpcs::{
    commit::{commit, EncodedMatrix, LigeritoParams},
    evalarg::total as joint,
    mosaic::{self, MosaicLayout},
    params::params_for_log_len,
    ringswitch::{self},
};
use mpoly::{PolyId, VirtualClaim};
use mprove::{
    address_bind::EXACT_COMPONENT, ecall_a1, memwire256 as twist, pcs, ram_init::SparseRam0,
    virtual_memory as owner,
};
use std::collections::HashMap;

fn point(seed: u128, n: usize) -> Vec<F> {
    (0..n)
        .map(|i| F {
            lo: K(seed + 137 * i as u128),
            hi: K(31 * seed + 101 * i as u128),
        })
        .collect()
}
fn unit(i: usize, n: usize) -> Vec<F> {
    (0..n)
        .map(|b| F::from_k(K(((i >> b) & 1) as u128)))
        .collect()
}
fn put(row: &mut [u8], base: u32, value: u64, width: usize) {
    for b in 0..width {
        row[base as usize + b] = ((value >> b) & 1) as u8;
    }
}
fn evaluate_segment(
    rows: &impl mprove::address_bind::TraceBits,
    l: &Layout,
    id: SegId,
    p: &[F],
) -> F {
    let n = l.log_t as usize;
    let r = mpoly::eq_table256(&p[..n]);
    let q = mpoly::eq_table256(&p[n..]);
    q.iter().enumerate().fold(F::ZERO, |v, (col, &w)| {
        v + w * r
            .iter()
            .enumerate()
            .filter(|(j, _)| rows.bit(*j, l.col_base(id) as usize + col) != 0)
            .fold(F::ZERO, |s, (_, &e)| s + e)
    })
}

#[test]
fn actual_guest_vs_queries_reach_both_memory_owners_and_their_sources() {
    use mprove::{
        protocol3,
        virtual_consumer::{Inventory, Owner},
    };
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../guests/committed/hot-cell-increment.elf");
    let program = mvm::elf::load(&std::fs::read(path).unwrap()).unwrap();
    let input = [0x31; 32];
    let mut records = Vec::new();
    mvm::micro::run_micro_with(
        &program,
        &mvm::virt::expand(&program).unwrap(),
        input,
        4096,
        &mut |r| records.push(r.clone()),
    )
    .unwrap();
    let system = protocol3::build_vs_with_records(&program, &records, &input).unwrap();
    let l = Layout::new(system.a_rom, 30, system.log_t);
    let memory = twist::build_mem_witness(&records, system.log_t);
    let initial = SparseRam0::from_program(&program).unwrap();
    let mut tp = Transcript::new("actual-vs-memory-owners");
    let (proof, _) = protocol3::prove_vs(&system, &input, &mut tp).unwrap();
    let mut tv = Transcript::new("actual-vs-memory-owners");
    let claims = protocol3::verify_vs(system.a_rom, system.log_t, &input, &proof, &mut tv).unwrap();
    let mut inventory = Inventory::from_vs(system.a_rom, system.log_t, &claims).unwrap();
    let cubes = l.seg_subcubes();
    for regs in [true, false] {
        let (_, requests) = inventory
            .take(if regs { Owner::Registers } else { Owner::Ram })
            .unwrap();
        let params = twist::TwistStageParams {
            a: if regs { 6 } else { 30 },
            d: if regs { 2 } else { 3 },
            p: if regs { 2 } else { 1 },
            n: system.log_t as usize,
            log_words: initial.log_slots(),
            regs,
            inc_code: if regs {
                twist::AUX_INC_REGS
            } else {
                twist::AUX_INC_RAM
            },
            prior_row_low: false,
        };
        let trace = if regs { &memory.regs } else { &memory.ram };
        let (proof, pr) = owner::prove(
            &mut tp,
            &l,
            &params,
            trace,
            if regs { None } else { Some(&initial) },
            &system.w_rows,
            &requests,
        )
        .unwrap();
        let vr = owner::verify(&mut tv, &l, &params, &requests, &proof).unwrap();
        assert_eq!(pr.direct.len(), vr.direct.len());
        let aux = twist::build_twist_aux(trace, &params);
        for c in &vr.direct {
            if c.code & EXACT_COMPONENT == 0 {
                let table = &aux.iter().find(|(id, _)| *id == c.code).unwrap().1;
                assert_eq!(
                    mprove::memstages::mle_eval_bits256(table, &c.point),
                    c.value
                );
            } else {
                let cube = &cubes[(c.code & !EXACT_COMPONENT) as usize];
                // An unpinned segment need not align its own origin to
                // every cube size. Evaluate the exact ABSOLUTE cube;
                // suffix-embedding into an imaginary whole Alu is wrong.
                let k = cube.log_len as usize;
                let ec = mpoly::eq_table256(&c.point[..k]);
                let er = mpoly::eq_table256(&c.point[k..]);
                let got = ec.iter().enumerate().filter(|(_, w)| **w != F::ZERO).fold(
                    F::ZERO,
                    |sum, (col, &w)| {
                        sum + w * er
                            .iter()
                            .enumerate()
                            .filter(|(row, _)| {
                                system.w_rows.bit(*row, cube.start as usize + col) != 0
                            })
                            .fold(F::ZERO, |s, (_, &r)| s + r)
                    },
                );
                assert_eq!(got, c.value);
            }
        }
        for q in &vr.bytecode {
            let PolyId::Segment(code) = q.poly else {
                panic!()
            };
            assert_eq!(
                evaluate_segment(
                    &system.w_rows,
                    &l,
                    SegId::from_code(code).unwrap(),
                    &q.point
                ),
                q.value
            );
        }
        let bits = initial.bit_table();
        let table = msumcheck::BitTab::from_bytes(&bits);
        for (p, v) in &vr.initial {
            assert_eq!(mprove::memstages::mle_eval_bits256(&table, p), *v);
        }
    }
    assert_eq!(
        tp.challenge_field256(dom::TWIST),
        tv.challenge_field256(dom::TWIST)
    );
    println!("ACTUAL_VS_MEMORY register=CONSUMED ram=CONSUMED source_columns=CHECKED initializer=CHECKED");
}

struct Fixture {
    l: Layout,
    rows: PackedBits,
    regs: TwistTrace,
    ram: TwistTrace,
    initial: SparseRam0,
    metadata: Vec<Vec<u8>>,
    a1: Vec<u64>,
}
fn fixture() -> Fixture {
    let l = Layout::new(4, 30, 2);
    let c = Cols::new(l.clone());
    let initial = SparseRam0 {
        entries: vec![
            (0, 0x1122334455667788),
            (1 << 28, 0x8899),
            ((1 << 29) - 1, 0xaabb),
        ],
    };
    let mut cells: HashMap<_, _> = initial.entries.iter().copied().collect();
    let ram = TwistTrace {
        a: 30,
        n: 2,
        read_addrs: vec![vec![0, 1 << 28, (1 << 29) - 1, 1 << 29]],
        write_addrs: vec![1 << 29, 1 << 28, 1 << 29, 1 << 29],
        incs: vec![0, 0x33445566, 0, 0],
        m0: vec![0],
    };
    let regs = TwistTrace {
        a: 6,
        n: 2,
        read_addrs: vec![vec![2, 5, 10, 0], vec![0, 2, 5, 0]],
        write_addrs: vec![11, 10, 7, 0],
        incs: vec![0x8000000000001122, 0xaabbccdd, 0x9988, 0],
        m0: vec![0; 64],
    };
    let mut rcells = HashMap::from([(2, mmem::twist::REG_SP_WORD)]);
    let mut rows = PackedBits::new(4, l.total_cols() as usize);
    let mut metadata = Vec::new();
    let mut a1 = Vec::new();
    for j in 0..4 {
        let mut row = vec![0u8; l.total_cols() as usize];
        let x11 = rcells.get(&11).copied().unwrap_or(0);
        a1.push(x11);
        put(&mut row, c.a(alu_bits::EC_A1, 0), x11, 64);
        let store = j == 1;
        let load = j == 0 || j == 2;
        row[c.fclass(if store {
            class::STORE
        } else if load {
            class::LOAD
        } else {
            class::HALT
        }) as usize] = 1;
        let address = ram.read_addrs[0][j];
        if store || load {
            put(&mut row, c.a(alu_bits::SUM, 0), (address as u64) << 3, 32);
        }
        row[c.fl(flags_bits::STORE_EN) as usize] = store as u8;
        row[c.fl(flags_bits::WEFF) as usize] = (j != 3) as u8;
        for (s, seg) in [SegId::Rs1v, SegId::Rs2v].into_iter().enumerate() {
            let idx = regs.read_addrs[s][j];
            put(
                &mut row,
                l.col_base(seg) as u32,
                rcells.get(&idx).copied().unwrap_or(0),
                64,
            );
            put(
                &mut row,
                if s == 0 { c.frs1(0) } else { c.frs2(0) },
                idx as u64,
                6,
            );
        }
        let wr = regs.write_addrs[j];
        let word = rcells.get(&wr).copied().unwrap_or(0) ^ regs.incs[j];
        put(&mut row, c.frd(0), wr as u64, 6);
        put(&mut row, c.rdv, word, 64);
        rcells.insert(wr, word);
        let old = cells.get(&address).copied().unwrap_or(0);
        put(&mut row, c.ram_r, old, 64);
        let wr = ram.write_addrs[j];
        let new = cells.get(&wr).copied().unwrap_or(0) ^ ram.incs[j];
        put(&mut row, c.ram_wv, new, 64);
        cells.insert(wr, new);
        put(
            &mut row,
            c.ram_wa,
            if store { (wr as u64) << 3 } else { 0 },
            32,
        );
        metadata.push(
            row[c.fetch as usize..c.fetch as usize + l.alloc_width(SegId::Fetch) as usize].to_vec(),
        );
        rows.pack_row(j, &row);
    }
    Fixture {
        l,
        rows,
        regs,
        ram,
        initial,
        metadata,
        a1,
    }
}
fn params(f: &Fixture, regs: bool) -> twist::TwistStageParams {
    twist::TwistStageParams {
        a: if regs { 6 } else { 30 },
        d: if regs { 2 } else { 3 },
        n: 2,
        p: if regs { 2 } else { 1 },
        log_words: f.initial.log_slots(),
        regs,
        inc_code: if regs {
            twist::AUX_INC_REGS
        } else {
            twist::AUX_INC_RAM
        },
        prior_row_low: false,
    }
}
fn requests(f: &Fixture, regs: bool) -> Vec<VirtualClaim> {
    let ids = if regs {
        [SegId::Rs1v, SegId::Rs2v, SegId::Rdv]
    } else {
        [SegId::RamR, SegId::RamWv, SegId::RamWa]
    };
    let mut requests = Vec::new();
    for (i, id) in ids.into_iter().enumerate() {
        for j in 0..3 {
            let point = point(
                11 + 91 * i as u128 + 47 * j,
                f.l.log_t as usize + f.l.alloc_width(id).trailing_zeros() as usize,
            );
            requests.push(VirtualClaim {
                poly: PolyId::Segment(id.code()),
                value: evaluate_segment(&f.rows, &f.l, id, &point),
                point,
            });
        }
    }
    requests
}

// All source commitments here contain only direct subcubes and the
// precomputed selector/increment auxiliaries. No Rs*v/Rdv/Ram*/Fetch/Pc.
struct Direct {
    ml: MosaicLayout,
    full: Vec<usize>,
    aux: Vec<u32>,
    lens: Vec<usize>,
    g: Vec<K>,
    params: LigeritoParams,
    root: [u8; 32],
    matrix: Option<EncodedMatrix>,
}
fn prepare(f: &Fixture) -> Direct {
    let full = owner::direct_components(&f.l).unwrap();
    let cubes = f.l.seg_subcubes();
    let mut lens: Vec<_> = full
        .iter()
        .map(|&i| cubes[i].log_len as usize + f.l.log_t as usize)
        .collect();
    let extra: Vec<_> = twist::build_twist_aux(&f.regs, &params(f, true))
        .into_iter()
        .chain(twist::build_twist_aux(&f.ram, &params(f, false)))
        .collect();
    let aux = extra.iter().map(|(id, _)| *id).collect::<Vec<_>>();
    lens.extend(extra.iter().map(|(_, t)| t.bits.trailing_zeros() as usize));
    let mut log = 13.max(*lens.iter().max().unwrap());
    let ml = loop {
        if let Ok(l) = MosaicLayout::with_log_len(&lens, log) {
            break l;
        }
        log += 1;
    };
    let mut g = vec![K::ZERO; 1usize << (ml.l() - 7)];
    let mut set = |index: usize| {
        g[index >> 7].0 |= 1u128 << (index & 127);
    };
    for (i, &original) in full.iter().enumerate() {
        let cube = &cubes[original];
        let width = 1usize << cube.log_len;
        for row in 0..f.rows.rows() {
            for col in 0..width {
                if f.rows.bit(row, cube.start as usize + col) != 0 {
                    set(ml.block_start(i) + col + row * width);
                }
            }
        }
    }
    for (j, (_, t)) in extra.iter().enumerate() {
        for k in 0..t.bits {
            if t.bit(k) {
                set(ml.block_start(full.len() + j) + k);
            }
        }
    }
    let params = params_for_log_len((ml.l() - 7) as u32);
    let (root, matrix) = commit(&g, &params);
    Direct {
        ml,
        full,
        aux,
        lens,
        g,
        params,
        root,
        matrix: Some(matrix),
    }
}
fn map(f: &Fixture, d: &Direct, claims: &[twist::StageClaim]) -> Vec<(usize, Vec<F>, F)> {
    claims
        .iter()
        .map(|c| {
            let i = if c.code & EXACT_COMPONENT != 0 {
                owner::remap_exact(&f.l, &d.full, c.code, c.point.len()).unwrap()
            } else {
                d.full.len()
                    + d.aux
                        .iter()
                        .position(|&x| x == c.code)
                        .expect("only auxiliaries may use codes")
            };
            assert_eq!(c.point.len(), d.lens[i]);
            (i, c.point.clone(), c.value)
        })
        .collect()
}
fn bind(ts: &mut Transcript, claims: &[(usize, Vec<F>, F)]) {
    for (i, p, v) in claims {
        ts.absorb_u32(dom::MOSAIC, *i as u32);
        for &x in p {
            ts.absorb_field256(dom::MOSAIC, x);
        }
        ts.absorb_field256(dom::MOSAIC, *v);
    }
}
fn discharge_public_metadata(f: &Fixture, queries: &[VirtualClaim]) -> Result<(), String> {
    // Verifier-owned public sequence for this memory relation, not data
    // extracted from a proof or a committed copy of the Fetch segment.
    for q in queries {
        if q.poly != PolyId::Segment(SegId::Fetch.code()) {
            return Err("unexpected metadata".into());
        }
        let n = f.l.log_t as usize;
        let er = mpoly::eq_table256(&q.point[..n]);
        let ec = mpoly::eq_table256(&q.point[n..]);
        let expected = er.iter().enumerate().fold(F::ZERO, |s, (j, &r)| {
            s + r * ec
                .iter()
                .enumerate()
                .filter(|(c, _)| f.metadata[j][*c] != 0)
                .fold(F::ZERO, |t, (_, &w)| t + w)
        });
        if expected != q.value {
            return Err("public bytecode metadata mismatch".into());
        }
    }
    Ok(())
}

#[test]
fn caller_batch_memory_addresses_and_sparse_initializer_close_in_one_total_pcs() {
    let f = fixture();
    let mut d = prepare(&f);
    let root = d.root;
    let ram_bits = f.initial.bit_table();
    let ram_params = mpcs::params::params_for_log_len_lagrange(f.initial.log_slots() as u32);
    let ram_root = commit(&ringswitch::pack_bits(&ram_bits), &ram_params).0;
    let rq = requests(&f, true);
    let aq = requests(&f, false);
    let mut tp = Transcript::new("memory-direct-composition");
    tp.absorb_bytes(dom::PCS, &root);
    tp.absorb_bytes(dom::PCS, &ram_root);
    let (rp, rr) = owner::prove(
        &mut tp,
        &f.l,
        &params(&f, true),
        &f.regs,
        None,
        &f.rows,
        &rq,
    )
    .unwrap();
    let (ap, ar) = owner::prove(
        &mut tp,
        &f.l,
        &params(&f, false),
        &f.ram,
        Some(&f.initial),
        &f.rows,
        &aq,
    )
    .unwrap();
    // Use the canonical, verifier-shaped payloads on the verifier path.
    let rbytes = owner::to_bytes(&f.l, &params(&f, true), &rp).unwrap();
    let abytes = owner::to_bytes(&f.l, &params(&f, false), &ap).unwrap();
    let rp = owner::from_bytes(&f.l, &params(&f, true), &rbytes).unwrap();
    let ap = owner::from_bytes(&f.l, &params(&f, false), &abytes).unwrap();
    discharge_public_metadata(&f, &rr.bytecode).unwrap();
    discharge_public_metadata(&f, &ar.bytecode).unwrap();
    assert!(rr.initial.is_empty());
    assert_eq!(ar.initial.len(), 60);
    let (a1proof, a1claims) = ecall_a1::prove(&mut tp, &f.l, &f.a1, &f.regs).unwrap();
    let mut direct = rr.direct;
    direct.extend(ar.direct);
    direct.extend(a1claims);
    let initial = ar.initial;
    let mut claims = map(&f, &d, &direct);
    // An actual A1-shaped source query preserves its verifier-owned full
    // Alu index through compaction, including repeated-size source cubes.
    let cubes = f.l.seg_subcubes();
    for (i, cube) in cubes
        .iter()
        .enumerate()
        .filter(|(_, c)| c.id == Some(SegId::Alu))
    {
        let p = unit(0, cube.log_len as usize + 2);
        let v = F::from_k(K(f.rows.bit(0, cube.start as usize) as u128));
        let compact =
            owner::remap_exact(&f.l, &d.full, EXACT_COMPONENT | i as u32, p.len()).unwrap();
        claims.push((compact, p, v));
    }
    bind(&mut tp, &claims);
    let wb = mosaic::prove_batch_packed(&mut tp, &d.ml, &d.g, &claims);
    let (wr, pt, value) =
        ringswitch::prove_ringswitch_with_eval_packed(&mut tp, &d.g, &wb.r_G, wb.v_G);
    let statement = joint::Statement {
        label: 0,
        params: d.params.clone(),
        root,
        point: pt,
        value,
    };
    let wi = joint::ProverInput {
        statement,
        table: d.g.clone(),
        matrix: d.matrix.take().unwrap(),
    };
    let (static_proof, ri) = pcs::total::reduce_program_table(
        pcs::total::RAM0,
        pcs::total::ProgramTable {
            bits: &ram_bits,
            claims: &initial,
            params_log_len: f.initial.log_slots() as u32,
            root: ram_root,
        },
        &mut tp,
    )
    .unwrap();
    let statements = vec![wi.statement.clone(), ri.statement.clone()];
    let total = joint::open(vec![wi, ri], &mut tp).unwrap();
    assert_eq!(
        total.top.len(),
        2,
        "one total proof, two source roots, one terminal"
    );
    let check = |rq: &[VirtualClaim],
                 aq: &[VirtualClaim],
                 rp: &owner::MemoryProof,
                 ap: &owner::MemoryProof,
                 root: [u8; 32],
                 ram_root: [u8; 32],
                 total: &joint::TotalProof|
     -> Result<(), String> {
        let mut tv = Transcript::new("memory-direct-composition");
        tv.absorb_bytes(dom::PCS, &root);
        tv.absorb_bytes(dom::PCS, &ram_root);
        let rr = owner::verify(&mut tv, &f.l, &params(&f, true), rq, rp)?;
        let ar = owner::verify(&mut tv, &f.l, &params(&f, false), aq, ap)?;
        let a1claims = ecall_a1::verify(&mut tv, &f.l, &a1proof)?;
        discharge_public_metadata(&f, &rr.bytecode)?;
        discharge_public_metadata(&f, &ar.bytecode)?;
        let mut residual = rr.direct;
        residual.extend(ar.direct);
        residual.extend(a1claims);
        let mut vc = map(&f, &d, &residual);
        vc.extend_from_slice(&claims[direct.len()..]);
        bind(&mut tv, &vc);
        let verified = mosaic::verify_batch(&mut tv, &d.ml, &vc, &wb.round_msgs, wb.v_G)?;
        if verified != wb.r_G {
            return Err("batch point echo".into());
        }
        let (p, v) = ringswitch::check_ringswitch(&mut tv, &wb.r_G, wb.v_G, &wr)?;
        let ws = joint::Statement {
            label: 0,
            params: d.params.clone(),
            root,
            point: p,
            value: v,
        };
        let rs = pcs::total::verify_program_table(
            pcs::total::RAM0,
            pcs::total::ProgramClaims {
                claims: &ar.initial,
                params_log_len: f.initial.log_slots() as u32,
                root: ram_root,
            },
            &static_proof,
            &mut tv,
        )?;
        if !joint::verify(&[ws, rs], total, &mut tv) {
            return Err("total PCS rejected".into());
        }
        Ok(())
    };
    check(&rq, &aq, &rp, &ap, root, ram_root, &total).unwrap();
    for (registers, bytes) in [(true, &rbytes), (false, &abytes)] {
        for cut in [0, 7, 8, bytes.len() - 1] {
            assert!(owner::from_bytes(&f.l, &params(&f, registers), &bytes[..cut]).is_err());
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(owner::from_bytes(&f.l, &params(&f, registers), &trailing).is_err());
        for i in (0..bytes.len()).step_by((bytes.len() / 32).max(1)) {
            let mut changed = bytes.clone();
            changed[i] ^= 1;
            if let Ok(proof) = owner::from_bytes(&f.l, &params(&f, registers), &changed) {
                let result = if registers {
                    check(&rq, &aq, &proof, &ap, root, ram_root, &total)
                } else {
                    check(&rq, &aq, &rp, &proof, root, ram_root, &total)
                };
                assert!(result.is_err(), "codec byte {i} registers={registers}");
            }
        }
    }
    for (register, qs) in [(true, &rq), (false, &aq)] {
        for i in 0..qs.len() {
            let mut changed = qs.clone();
            changed[i].value = changed[i].value + F::ONE;
            let (r, a) = if register {
                (&changed[..], &aq[..])
            } else {
                (&rq[..], &changed[..])
            };
            assert!(check(r, a, &rp, &ap, root, ram_root, &total).is_err());
            let mut changed = qs.clone();
            changed[i].point[0] = changed[i].point[0] + F::ONE;
            let (r, a) = if register {
                (&changed[..], &aq[..])
            } else {
                (&rq[..], &changed[..])
            };
            assert!(check(r, a, &rp, &ap, root, ram_root, &total).is_err());
        }
    }
    let mut badroot = root;
    badroot[0] ^= 1;
    assert!(check(&rq, &aq, &rp, &ap, badroot, ram_root, &total).is_err());
    let mut badroot = ram_root;
    badroot[0] ^= 1;
    assert!(check(&rq, &aq, &rp, &ap, root, badroot, &total).is_err());
    let mut changed = total.clone();
    changed.terminal_value = changed.terminal_value + F::ONE;
    assert!(check(&rq, &aq, &rp, &ap, root, ram_root, &changed).is_err());
    let mut changed = total.clone();
    changed.top[0].rows[0][0].0 ^= 1;
    assert!(check(&rq, &aq, &rp, &ap, root, ram_root, &changed).is_err());
    for registers in [true, false] {
        let original = if registers { &rp } else { &ap };
        let rejects = |changed: &owner::MemoryProof| {
            if registers {
                check(&rq, &aq, changed, &ap, root, ram_root, &total).is_err()
            } else {
                check(&rq, &aq, &rp, changed, root, ram_root, &total).is_err()
            }
        };
        for i in 0..original.batch.values.len() {
            let mut changed = original.clone();
            changed.batch.values[i] = changed.batch.values[i] + F::ONE;
            assert!(rejects(&changed));
        }
        for a in 0..original.memory.addresses.len() {
            for i in 0..original.memory.addresses[a].columns.len() {
                let mut changed = original.clone();
                changed.memory.addresses[a].columns[i] =
                    changed.memory.addresses[a].columns[i] + F::ONE;
                assert!(rejects(&changed), "address {a} column {i}");
            }
        }
        for a in 0..original.memory.initial.len() {
            for i in 0..original.memory.initial[a].finals.len() {
                let mut changed = original.clone();
                changed.memory.initial[a].finals[i] = changed.memory.initial[a].finals[i] + F::ONE;
                assert!(rejects(&changed), "initializer {a} final {i}");
            }
        }
        let mut changed = original.clone();
        changed.memory.addresses.clear();
        assert!(rejects(&changed));
    }
    for i in 0..ap.write_address.as_ref().unwrap().columns.len() {
        let mut changed = ap.clone();
        let value = &mut changed.write_address.as_mut().unwrap().columns[i];
        *value = *value + F::ONE;
        assert!(check(&rq, &aq, &rp, &changed, root, ram_root, &total).is_err());
    }
    assert!(!joint::verify(
        &statements[..1],
        &total,
        &mut Transcript::new("memory-direct-composition")
    ));
    for (i, cube) in cubes.iter().enumerate() {
        let ok = d.full.contains(&i);
        assert_eq!(
            owner::remap_exact(
                &f.l,
                &d.full,
                EXACT_COMPONENT | i as u32,
                cube.log_len as usize + 2
            )
            .is_ok(),
            ok
        );
    }
    println!("VIRTUAL_MEMORY_COMPOSITION register_queries=9 ram_queries=9 sparse_residuals=60 virtual_commitments=0 source_roots=2 total_proofs=1 terminal=BOUND modified_requests=REJECT modified_keys=REJECT modified_proof=REJECT exact_indices=REMAPPED");
}
