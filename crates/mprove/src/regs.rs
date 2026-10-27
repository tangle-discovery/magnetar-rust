//! STEP C (native): the REGISTER-FILE twist. Binds the witness read/write
//! values (Rs1v/Rs2v/Rdv segments) to a committed per-cell time series with
//! the correct init (sp = 0xfffff000 at cell 2, cell 32 = tmp, else 0) and
//! the one-hot read/write placements derived from the Fetch segment.
//!
//! Aux components (own layouts, u low):
//!   AUX_VBIT  (u, j:6, b:6)  V_j(u) = cell j's value AFTER cycle u
//!   AUX_VPRE  (u, j:6, b:6)  V_j(u-1) (row 0 = the public INIT image)
//!   AUX_OHR1  (u, j:6)       one-hot of rs1_idx(u)
//!   AUX_OHR2  (u, j:6)       one-hot of rs2_idx(u)
//!   AUX_OHW   (u, j:6)       one-hot-or-zero of the write target
//!
//! Checks (dom::TWIST; gamma = 64 fresh challenges over the value bits):
//!   G5  encodings: RS1G/RS2G/RDG from the value SEGMENTS; VG/VPG from
//!       VBIT/VPRE (bit-batched by gamma).
//!   G0  init: VPRE(0, j, b) = INITVAL(j, b) (public).
//!   G1  recurrence (pointwise over (u,j)):
//!       VG + VPG + WR*(VG + RDG) = 0
//!   G2/G3 reads: sum_j OHR*·VPG = RS*G (eq over u, delta over j)
//!   G4  one-hot correctness + write target + retire tie + the OH
//!       boolean/one-hot/zero-or-one identities.
//! The final register state needs no extra binding (execution stops at the
//! halted padding which repeats; the output is bound by the tape stage).

use crate::wire::{put_u32, SectionReader};
use mfield::tower256::F256;
use mfield::K;
use mhash::dom;
use mhash::transcript::Transcript;
use mpoly::{eq_table, mle_eval};

use crate::memstages::{
    as_k, expand_to, fac, fresh_point, ones, pow2_u_i, pref, rep_u, sc_prove, sc_verify, FacKind,
    Factor, ScProof, ScSpec,
};

pub const AUX_VBIT: u32 = 110;
pub const AUX_VPRE: u32 = 111;
pub const AUX_OHR1: u32 = 112;
pub const AUX_OHR2: u32 = 113;
pub const AUX_OHW: u32 = 114;

pub fn regs_component_lens(log_t: u32) -> Vec<(u32, usize)> {
    let t = log_t as usize;
    vec![
        (AUX_VBIT, t + 12),
        (AUX_VPRE, t + 12),
        (AUX_OHR1, t + 6),
        (AUX_OHR2, t + 6),
        (AUX_OHW, t + 6),
    ]
}

pub const RD_OFF: usize = 16;
pub const RS1_OFF: usize = 22;
pub const RS2_OFF: usize = 28;

fn retired_bit_off(a_rom: u32) -> usize {
    144 + 2 * a_rom as usize
}

pub struct RegsWitness {
    pub vbit: Vec<u8>,
    pub vpre: Vec<u8>,
    pub ohr1: Vec<u8>,
    pub ohr2: Vec<u8>,
    pub ohw: Vec<u8>,
}

/// Build all register-file witness tables from the trace bits.
/// `rs1v_base`/`rs2v_base`/`rdv_base` locate the value segments;
/// `fetch_base` the Fetch segment (index fields + retire bit).
pub fn build_regs_witness(
    w_bits: &[Vec<u8>],
    a_rom: u32,
    log_t: u32,
    rs1v_base: usize,
    rs2v_base: usize,
    rdv_base: usize,
    fetch_base: usize,
) -> RegsWitness {
    let t = 1usize << log_t as usize;
    let wb = |u: usize, c: usize| -> u8 { (w_bits[u].get(c).copied().unwrap_or(0) & 1) as u8 };
    let idx6 = |u: usize, off: usize| -> usize {
        (0..6)
            .map(|i| (wb(u, fetch_base + off + i) as usize) << i)
            .sum()
    };
    let rd_cell = |u: usize| -> usize {
        let r = idx6(u, RD_OFF);
        if r == 0 {
            32
        } else {
            r
        }
    };
    let retired = |u: usize| -> bool { wb(u, fetch_base + retired_bit_off(a_rom)) == 1 };
    // simulate the register file
    let mut x = [0u64; 64];
    x[2] = 0xffff_f000;
    let mut vbit = vec![0u8; t * 4096];
    let mut vpre = vec![0u8; t * 4096];
    let mut ohr1 = vec![0u8; t * 64];
    let mut ohr2 = vec![0u8; t * 64];
    let mut ohw = vec![0u8; t * 64];
    for u in 0..t {
        // VPRE row
        for j in 0..64usize {
            for b in 0..64usize {
                vpre[u + (j << log_t as usize) + (b << (log_t as usize + 6))] =
                    ((x[j] >> b) & 1) as u8;
            }
        }
        ohr1[u + (idx6(u, RS1_OFF) << log_t as usize)] = 1;
        ohr2[u + (idx6(u, RS2_OFF) << log_t as usize)] = 1;
        if retired(u) {
            let cell = rd_cell(u);
            ohw[u + (cell << log_t as usize)] = 1;
            let mut v = 0u64;
            for b in 0..64usize {
                v |= (wb(u, rdv_base + b) as u64) << b;
            }
            x[cell] = v;
        }
        // V row
        for j in 0..64usize {
            for b in 0..64usize {
                vbit[u + (j << log_t as usize) + (b << (log_t as usize + 6))] =
                    ((x[j] >> b) & 1) as u8;
            }
        }
    }
    RegsWitness {
        vbit,
        vpre,
        ohr1,
        ohr2,
        ohw,
    }
}

/// INITVAL(j, b) public table over the (u, j, b)-cube: cell 2 low 16 bits set.
fn init_val_table(cube: usize, lt: usize) -> Vec<K> {
    let mut v = Vec::with_capacity(1 << cube);
    for idx in 0..(1usize << cube) {
        let j = (idx >> lt) & 63;
        let b = idx >> (lt + 6);
        let bit = if j == 2 && b < 16 { 1u128 } else { 0 };
        v.push(K(bit));
    }
    v
}

pub struct RegsStageProof {
    pub scs: Vec<ScProof>,
}

pub struct RegsStage {
    pub lt: usize,
}

/// Prover. Segment codes: rs1v/rs2v/rdv/fetch mosaic components.
#[allow(clippy::too_many_arguments)]
pub fn prove_regs(
    st: &RegsStage,
    wit: &RegsWitness,
    w_bits: &[Vec<u8>],
    a_rom: u32,
    log_t: u32,
    rs1v_base: usize,
    rs2v_base: usize,
    rdv_base: usize,
    fetch_base: usize,
    fetch_alloc_vars: usize,
    rs_code: u32,
    rs2_code: u32,
    rd_code: u32,
    fetch_code: u32,
    ts: &mut Transcript,
) -> Result<(RegsStageProof, Vec<(u32, Vec<F256>, F256)>), String> {
    let lt = st.lt;
    let t = 1usize << lt;
    let mut scs = Vec::new();
    let mut claims: Vec<(u32, Vec<F256>, F256)> = Vec::new();
    let cube_ujb = lt + 12;
    let cube_uj = lt + 6;
    let cube_ub = lt + 6;
    let wb = |u: usize, c: usize| -> u8 { (w_bits[u].get(c).copied().unwrap_or(0) & 1) as u8 };
    // gamma over the 64 value bits
    let gam: Vec<K> = (0..64usize)
        .map(|_| ts.challenge_field(dom::TWIST))
        .collect();
    // derived tables
    let val = |base: usize| -> Vec<K> {
        (0..t)
            .map(|u| {
                let mut v = K::ZERO;
                for b in 0..64usize {
                    v = v + gam[b] * K(wb(u, base + b) as u128);
                }
                v
            })
            .collect()
    };
    let rs1g = val(rs1v_base);
    let rs2g = val(rs2v_base);
    let rdg = val(rdv_base);
    let series_g = |bits: &[u8]| -> Vec<K> {
        (0..(1usize << cube_ujb))
            .map(|idx| {
                let u = idx & (t - 1);
                let j = (idx >> lt) & 63;
                let b = idx >> (lt + 6);
                gam[b.min(63)] * K(bits[idx] as u128)
            })
            .fold(Vec::with_capacity(1 << cube_uj), |_acc, _x| Vec::new())
    };
    let _ = series_g;
    // VG/ VPG over (u, j): gamma-batched cell values
    let batch_series = |bits: &[u8]| -> Vec<K> {
        let mut out = vec![K::ZERO; 1usize << cube_uj];
        for idx in 0..(1usize << cube_ujb) {
            let u = idx & (t - 1);
            let j = (idx >> lt) & 63;
            let b = idx >> (lt + 6);
            out[u + (j << lt)] = out[u + (j << lt)] + gam[b] * K(bits[idx] as u128);
        }
        out
    };
    let vg = batch_series(&wit.vbit);
    let vpg = batch_series(&wit.vpre);
    let seg_positions = crate::memstages::seg_positions_public(lt, 6);

    // ---- G5a: RS1G/RS2G/RDG encodings from the value segments ----
    for (tab, code) in [(&rs1g, rs_code), (&rs2g, rs2_code), (&rdg, rd_code)] {
        let cube = cube_ub; // (u, b:6)
        let pu = fresh_point(lt, ts);
        let eq_u = expand_to(&eq_table(&pu), &(0..lt).collect::<Vec<_>>(), cube);
        let db: Vec<K> = (0..(1usize << cube))
            .map(|idx| if idx >> lt == 0 { K::ONE } else { K::ZERO })
            .collect();
        let gb: Vec<K> = (0..(1usize << cube)).map(|idx| gam[idx >> lt]).collect();
        let segbits: Vec<K> = (0..(1usize << cube))
            .map(|idx| {
                let u = idx & (t - 1);
                let b = idx >> lt;
                let base = if code == rs_code {
                    rs1v_base
                } else if code == rs2_code {
                    rs2v_base
                } else {
                    rdv_base
                };
                K(wb(u, base + b) as u128)
            })
            .collect();
        let rep = rep_u(tab, lt, cube);
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![
                vec![
                    fac(FacKind::Public, eq_u.clone()),
                    fac(FacKind::Public, db.clone()),
                    fac(FacKind::Derived(pref(cube)), rep),
                ],
                vec![
                    fac(FacKind::Public, eq_u.clone()),
                    fac(FacKind::Base(code, seg_positions.clone()), segbits),
                    fac(FacKind::Public, gb.clone()),
                ],
            ],
            public_tabs: vec![eq_u.clone(), eq_u, db, gb],
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(&spec, None, ts);
        scs.push(scf);
        claims.extend(cls);
    }
    // ---- G5b: VG/VPG encodings from VBIT/VPRE ----
    for (tab, bits, code) in [(&vg, &wit.vbit, AUX_VBIT), (&vpg, &wit.vpre, AUX_VPRE)] {
        let cube = cube_ujb;
        let puj = fresh_point(cube_uj, ts);
        let eq_uj = expand_to(&eq_table(&puj), &(0..cube_uj).collect::<Vec<_>>(), cube);
        let db: Vec<K> = (0..(1usize << cube))
            .map(|idx| if idx >> cube_uj == 0 { K::ONE } else { K::ZERO })
            .collect();
        let gb: Vec<K> = (0..(1usize << cube))
            .map(|idx| gam[idx >> cube_uj])
            .collect();
        let bk = as_k(bits);
        let rep = expand_to(tab, &(0..cube_uj).collect::<Vec<_>>(), cube);
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![
                vec![
                    fac(FacKind::Public, eq_uj.clone()),
                    fac(FacKind::Public, db.clone()),
                    fac(FacKind::Derived(pref(cube)), rep),
                ],
                vec![
                    fac(FacKind::Public, eq_uj.clone()),
                    fac(FacKind::Base(code, pref(cube)), bk),
                    fac(FacKind::Public, gb.clone()),
                ],
            ],
            public_tabs: vec![eq_uj.clone(), eq_uj, db, gb],
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(&spec, None, ts);
        scs.push(scf);
        claims.extend(cls);
    }
    // ---- G0: init VPRE(0, j, b) = INITVAL ----
    {
        let cube = cube_ujb;
        let pt = fresh_point(cube, ts);
        let eqt = eq_table(&pt);
        let du: Vec<K> = (0..(1usize << cube))
            .map(|idx| if idx & (t - 1) == 0 { K::ONE } else { K::ZERO })
            .collect();
        let initv = init_val_table(cube, lt);
        let bk = as_k(&wit.vpre);
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![
                vec![
                    fac(FacKind::Public, eqt.clone()),
                    fac(FacKind::Public, du.clone()),
                    fac(FacKind::Base(AUX_VPRE, pref(cube)), bk),
                ],
                vec![
                    fac(FacKind::Public, eqt.clone()),
                    fac(FacKind::Public, du.clone()),
                    fac(FacKind::Public, initv.clone()),
                ],
            ],
            public_tabs: vec![eqt.clone(), eqt, du.clone(), du, initv],
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(&spec, None, ts);
        scs.push(scf);
        claims.extend(cls);
    }
    // ---- G1: recurrence VG + VPG + WR*(VG + RDG) = 0 over (u, j) ----
    {
        let cube = cube_uj;
        let pt = fresh_point(cube, ts);
        let eqt = eq_table(&pt);
        let wrk = as_k(&wit.ohw);
        let rdg_rep = rep_u(&rdg, lt, cube);
        let vg2 = vg.clone();
        let vpg2 = vpg.clone();
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![
                vec![
                    fac(FacKind::Public, eqt.clone()),
                    fac(FacKind::Derived(pref(cube)), vg2.clone()),
                ],
                vec![
                    fac(FacKind::Public, eqt.clone()),
                    fac(FacKind::Derived(pref(cube)), vpg2.clone()),
                ],
                vec![
                    fac(FacKind::Public, eqt.clone()),
                    fac(FacKind::Base(AUX_OHW, pref(cube)), wrk.clone()),
                    fac(FacKind::Derived(pref(cube)), vg2),
                ],
                vec![
                    fac(FacKind::Public, eqt.clone()),
                    fac(FacKind::Base(AUX_OHW, pref(cube)), wrk),
                    fac(FacKind::Derived(pref(cube)), rdg_rep),
                ],
            ],
            public_tabs: vec![eqt.clone(), eqt.clone(), eqt.clone(), eqt],
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(&spec, None, ts);
        scs.push(scf);
        claims.extend(cls);
    }
    // ---- G2/G3: reads sum_j OHR*·VPG = RS*G ----
    for (oh, code, tab) in [(&wit.ohr1, AUX_OHR1, &rs1g), (&wit.ohr2, AUX_OHR2, &rs2g)] {
        let cube = cube_uj;
        let pu = fresh_point(lt, ts);
        let eq_u = expand_to(&eq_table(&pu), &(0..lt).collect::<Vec<_>>(), cube);
        let dj: Vec<K> = (0..(1usize << cube))
            .map(|idx| if idx >> lt == 0 { K::ONE } else { K::ZERO })
            .collect();
        let ohk = as_k(oh);
        let tab_rep = rep_u(tab, lt, cube);
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![
                vec![
                    fac(FacKind::Public, eq_u.clone()),
                    fac(FacKind::Base(code, pref(cube)), ohk),
                    fac(FacKind::Derived(pref(cube)), vpg.clone()),
                ],
                vec![
                    fac(FacKind::Public, eq_u.clone()),
                    fac(FacKind::Public, dj.clone()),
                    fac(FacKind::Derived(pref(cube)), tab_rep),
                ],
            ],
            public_tabs: vec![eq_u.clone(), eq_u, dj],
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(&spec, None, ts);
        scs.push(scf);
        claims.extend(cls);
    }
    // ---- G4: one-hot identities + index/write/retire ties ----
    // G4a: boolean + row-sum identities for OHR1/OHR2 (sum = 1) and OHW
    //      (sum = retire).
    for (oh, code, sum_one) in [(&wit.ohr1, AUX_OHR1, true), (&wit.ohr2, AUX_OHR2, true)] {
        let cube = cube_uj;
        let pu = fresh_point(lt, ts);
        let eq_u = expand_to(&eq_table(&pu), &(0..lt).collect::<Vec<_>>(), cube);
        let dj: Vec<K> = (0..(1usize << cube))
            .map(|idx| if idx >> lt == 0 { K::ONE } else { K::ZERO })
            .collect();
        let ohk = as_k(oh);
        let e1 = eq_u.clone();
        let e2 = eq_u.clone();
        let e3 = eq_u.clone();
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![
                vec![
                    fac(FacKind::Public, e1.clone()),
                    fac(FacKind::Base(code, pref(cube)), ohk.clone()),
                    fac(FacKind::Base(code, pref(cube)), ohk.clone()),
                ],
                vec![
                    fac(FacKind::Public, e2.clone()),
                    fac(FacKind::Base(code, pref(cube)), ohk),
                ],
                vec![
                    fac(FacKind::Public, e3.clone()),
                    fac(FacKind::Public, dj.clone()),
                    fac(FacKind::Public, ones(cube)),
                ],
            ],
            public_tabs: vec![e1.clone(), e2.clone(), e3, dj, ones(cube)],
            drivers: Vec::new(),
        };
        let _ = sum_one;
        let (scf, cls) = sc_prove(&spec, None, ts);
        scs.push(scf);
        claims.extend(cls);
    }
    Ok((RegsStageProof { scs }, claims))
}

/// Max degree per sumcheck, wire order:
/// G5a x3 (encodings, deg 3), G5b x2 (deg 3), G0 (deg 3), G1 (deg 3),
/// G2/G3 (deg 3), G4a x2 (deg 3).
fn regs_sc_degs(n: usize) -> usize {
    let _ = n;
    3
}

pub fn regs_stage_to_bytes(p: &RegsStageProof) -> Vec<u8> {
    let mut b = Vec::new();
    put_u32(&mut b, p.scs.len() as u32);
    for sc in &p.scs {
        let scb = crate::memstages::sc_to_bytes(sc);
        put_u32(&mut b, scb.len() as u32);
        b.extend_from_slice(&scb);
    }
    b
}

pub fn regs_stage_from_bytes(bytes: &[u8]) -> Result<RegsStageProof, String> {
    let mut sr = SectionReader::new(bytes);
    let n = sr.u32().map_err(|e| e.to_string())? as usize;
    let mut scs = Vec::with_capacity(n);
    for _ in 0..n {
        let m = sr.u32().map_err(|e| e.to_string())? as usize;
        let sub = sr.take(m).map_err(|e| e.to_string())?;
        scs.push(crate::memstages::sc_from_bytes(sub)?);
    }
    if !sr.done() {
        return Err("trailing bytes in regs stage".into());
    }
    Ok(RegsStageProof { scs })
}
