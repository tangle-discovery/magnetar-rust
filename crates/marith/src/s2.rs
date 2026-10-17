//! s2 — the GF(2^128) SIMD R1CS relation over one virtual cycle (C=1):
//! packed word selects and linear checks (paper §5.1). Coefficients are u128
//! in the public packing basis (β_i = 1<<i). Every row is registered with a
//! stable id and carries its identity. The out-mux and B-operand mux are
//! packed here (one row covers a 64-bit family); the retired increment needs
//! real carries and lives in s1 (documented deviation: integer +1 is not
//! K-linear; s1's RCARRY chain + next.retired rows are the binding).

use crate::cols::Cols;
use crate::constraints::{ConstraintRegistry, S2_ID_BASE};

use crate::r1cs::{R1csRow, SparseR1cs, ZCols};
use crate::visa::{alu_bits as ab, class, MachineConfig};

const ONES: u128 = u64::MAX as u128; // Σ_{i<64} β_i
const HI_ONES: u128 = 0xFFFF_FFFF_0000_0000; // Σ_{32≤i<64} β_i

fn beta(i: u32) -> u128 {
    1u128 << i
}
fn betas(n: u32) -> Vec<(u32, u128)> {
    (0..n).map(|i| (i, beta(i))).collect()
}

struct B2<'a> {
    reg: &'a mut ConstraintRegistry,
    rows: Vec<R1csRow<u128>>,
    one: u32,
}

impl<'a> B2<'a> {
    fn row(&mut self, name: &'static str, id: &'static str, a: Vec<(u32, u128)>, b: Vec<(u32, u128)>, c: Vec<(u32, u128)>) {
        let idn = self.reg.register(S2_ID_BASE, name, id);
        self.rows.push(R1csRow { id: idn, a, b, c });
    }
    /// packed linear row Σ(β-forms in a) = Σ(β-forms in c); B = one.
    fn plin(
        &mut self,
        name: &'static str,
        id: &'static str,
        a: Vec<(u32, u128)>,
        c: Vec<(u32, u128)>,
    ) {
        let idn = self.reg.register(S2_ID_BASE, name, id);
        let one = self.one;
        self.rows.push(R1csRow { id: idn, a, b: vec![(one, 1)], c });
    }
}

/// β-form of one 64-bit word at base column.
fn pk(base: u32) -> Vec<(u32, u128)> {
    betas_mapped(base, 64)
}

/// β-form of one 32-bit word at base column.
fn pk32(base: u32) -> Vec<(u32, u128)> {
    betas_mapped(base, 32)
}

pub struct S2 {
    pub mats: SparseR1cs<u128>,
    pub reg: ConstraintRegistry,
}

/// Build the s2 relation.
pub fn build_s2(cols: &Cols, cfg: &MachineConfig, zc: &ZCols) -> S2 {
    // Machine-config gating mirrors s1 (see s1.rs); all s2 families serve
    // enabled-by-default classes and are emitted for FULL.
    let _ = cfg;
    let mut reg = ConstraintRegistry::new();
    let mut b = B2 { reg: &mut reg, rows: Vec::new(), one: zc.one };
    let c = cols;
    let one = zc.one;
    let a_rom = c.a_rom;

    // ---- B-operand mux ----
    // Σβ T1 = s_imm · Σβ IMM
    b.row(
        "bmux.t1",
        "Σβ T1 = s_imm·Σβ IMM (s_imm = LOAD+STORE+AUIPC+JSEL+JSELA+RS2ZG)",
        vec![
            (c.fclass(class::LOAD), 1),
            (c.fclass(class::STORE), 1),
            (c.fclass(class::AUIPC), 1),
            (c.a(ab::JSEL, 0), 1),
            (c.a(ab::JSELA, 0), 1),
            (c.a(ab::RS2ZG, 0), 1),
        ],
        (0..64).map(|i| (c.fimm(i), beta(i))).collect(),
        betas_mapped(c.a(ab::T1, 0), 64),
    );
    // Σβ T2 = s_imm · Σβ RS2V
    b.row(
        "bmux.t2",
        "Σβ T2 = s_imm·Σβ RS2V (raw = s_imm ? imm : rs2v)",
        vec![
            (c.fclass(class::LOAD), 1),
            (c.fclass(class::STORE), 1),
            (c.fclass(class::AUIPC), 1),
            (c.a(ab::JSEL, 0), 1),
            (c.a(ab::JSELA, 0), 1),
            (c.a(ab::RS2ZG, 0), 1),
        ],
        (0..64).map(|i| (c.rs2v as u32 + i, beta(i))).collect(),
        betas_mapped(c.a(ab::T2, 0), 64),
    );
    // Σβ RAW = Σβ T1 + Σβ T2 + Σβ RS2V
    b.plin(
        "bmux.raw",
        "Σβ RAW = Σβ T1 + Σβ T2 + Σβ RS2V",
        pk(c.a(ab::RAW, 0))
            .into_iter()
            .chain(pk(c.a(ab::T1, 0)))
            .chain(pk(c.a(ab::T2, 0)))
            .chain(pk(c.rs2v as u32))
            .collect(),
        vec![],
    );
    // Σβ(B ⊕ RAW) = neg · ONES  (B = RAW ⊕ neg·(2^64−1))
    b.row(
        "bmux.neg",
        "Σβ(B⊕RAW) = neg·ONES (neg = OPOH[SUB]+[SUBW]+[SLT]+[SLTU]+class[BRANCH])",
        vec![
            (c.a(ab::OPOH, crate::visa::op::SUB), 1),
            (c.a(ab::OPOH, crate::visa::op::SUBW), 1),
            (c.a(ab::OPOH, crate::visa::op::SLT), 1),
            (c.a(ab::OPOH, crate::visa::op::SLTU), 1),
            (c.fclass(class::BRANCH), 1),
        ],
        vec![(one, ONES)],
        (0..64)
            .map(|i| (c.a(ab::B, i), beta(i)))
            .chain((0..64).map(|i| (c.a(ab::RAW, i), beta(i))))
            .collect(),
    );

    // ---- A-operand mux (AUIPC) ----
    b.row(
        "amux.d1",
        "Σβ D1 = class[AUIPC]·(Σβ RS1V + Σβ PC)",
        vec![(c.fclass(class::AUIPC), 1)],
        (0..64)
            .map(|i| (c.rs1v as u32 + i, beta(i)))
            .chain((0..32).map(|i| (c.fpc(i), beta(i))))
            .collect(),
        betas_mapped(c.a(ab::D1, 0), 64),
    );
    b.plin(
        "amux.a",
        "Σβ A = Σβ RS1V + Σβ D1",
        pk(c.a(ab::A, 0))
            .into_iter()
            .chain(pk(c.rs1v as u32))
            .chain(pk(c.a(ab::D1, 0)))
            .collect(),
        vec![],
    );

    // ---- branch npc pair select into WDEL ----
    b.row(
        "pc.wdel",
        "Σβ WDEL = TAKB·(Σβ NPC_T + Σβ NPC_NT)",
        vec![(c.a(ab::TAKB, 0), 1)],
        (0..a_rom)
            .map(|i| (c.fnpc_t(i), beta(i)))
            .chain((0..a_rom).map(|i| (c.fnpc_nt(i), beta(i))))
            .collect(),
        (0..a_rom).map(|i| (c.a(ab::WDEL, i), beta(i))).collect(),
    );

    // ---- rd write-enable select ----
    b.row(
        "rd.weff",
        "Σβ RDV = WEFF·Σβ OUT",
        vec![(c.fl(crate::layout::flags_bits::WEFF), 1)],
        (0..64).map(|i| (c.a(ab::OUT, i), beta(i))).collect(),
        (0..64).map(|i| (c.rdv as u32 + i, beta(i))).collect(),
    );

    // ---- RSEL packed select (paper's b·D = OUT' form) ----
    b.row(
        "rsel.select",
        "Σβ RSELT = RSELB·(Σβ SHIFT_OUT + Σβ RS1V)  [feeds out-mux source 11]",
        vec![(c.a(ab::RSELB, 0), 1)],
        (0..64)
            .map(|i| (c.shift_out as u32 + i, beta(i)))
            .chain((0..64).map(|i| (c.rs1v as u32 + i, beta(i))))
            .collect(),
        betas_mapped(c.a(ab::RSELT, 0), 64),
    );

    // ---- D5: JALR-COMMIT effective-target (eff_pc) claim hook ----
    // Shout's dynamic lookup consumes this direct witness; bound here to the
    // in-row arithmetic: COMMIT_SEL eff_pc = rs1v & !1 (low 32),
    // COMMIT_ADD eff_pc = (rs1v + imm) & !1 = SUM & !1 (low 32).
    b.row(
        "jalr.epcs",
        "Σβ EPCS = JSEL·Σβ_{1≤i<33}(rs1v_i)",
        vec![(c.a(ab::JSEL, 0), 1)],
        (1..33u32).map(|i| (c.rs1v as u32 + i, beta(i))).collect(),
        (0..32u32).map(|i| (c.a(ab::EPCS, i), beta(i))).collect(),
    );
    b.row(
        "jalr.epca",
        "Σβ EPCA = JSELA·Σβ_{1≤i<33}(SUM_i)",
        vec![(c.a(ab::JSELA, 0), 1)],
        (1..33u32).map(|i| (c.a(ab::SUM, i), beta(i))).collect(),
        (0..32u32).map(|i| (c.a(ab::EPCA, i), beta(i))).collect(),
    );
    b.plin(
        "jalr.effpc",
        "Σβ_{<32} EFFPC = EPCS ⊕ EPCA; EFFPC_0 = 0 (target & !1)",
        (0..32u32).flat_map(|i| {
            if i == 0 {
                vec![(c.a(ab::EFFPC, 0), beta(0))]
            } else {
                vec![(c.a(ab::EFFPC, i), beta(i))]
            }
        })
        .chain(pk32(c.a(ab::EPCS, 0)))
        .chain(pk32(c.a(ab::EPCA, 0)))
        .collect(),
        vec![],
    );

    // ---- store copy binds ----
    b.row(
        "store.old",
        "class[STORE]·(Σβ(store_copy.old ⊕ ram_r)) = 0",
        vec![(c.fclass(class::STORE), 1)],
        pk(c.store_old(0)).into_iter().chain(pk(c.ram_r as u32)).collect(),
        vec![],
    );
    b.row(
        "store.src",
        "class[STORE]·(Σβ(store_copy.src ⊕ rs2v)) = 0",
        vec![(c.fclass(class::STORE), 1)],
        pk(c.store_src(0)).into_iter().chain(pk(c.rs2v as u32)).collect(),
        vec![],
    );
    b.row(
        "store.wa",
        "class[STORE]·(Σβ_{3≤i<30}(ram_wa_i ⊕ SUM_i)) = 0",
        vec![(c.fclass(class::STORE), 1)],
        (3..30u32)
            .flat_map(|i| vec![(c.ram_wa as u32 + i, beta(i)), (c.a(ab::SUM, i), beta(i))])
            .collect(),
        vec![],
    );
    b.plin(
        "store.wa0",
        "Σβ_{i<3} ram_wa_i = 0",
        (0..3u32).map(|i| (c.ram_wa as u32 + i, beta(i))).collect(),
        vec![],
    );

    // ---- tape emission linear checks ----
    // Σβ(TAPE.BYTES ⊕ TAPEP) = 0 (bytes = hasbyte-masked rs2v, s1 computes
    // TAPEP; the packed bind lives here).
    b.plin(
        "tape.bytes",
        "Σβ(TAPE.BYTES ⊕ TAPEP) = 0",
        pk(c.tape_byte(0, 0)).into_iter().chain(pk(c.a(ab::TAPEP, 0))).collect(),
        vec![],
    );

    // ---- packed out-mux: SELT[s] = SELS[s]·W_s, Σβ OUT = Σ_s Σβ SELT[s] ----
    let src: [Vec<(u32, u128)>; 16] = {
        let mut s0 = Vec::new();
        for i in 0..64 {
            s0.push((c.a(ab::SUM, i), beta(i)));
        }
        let mut s1w = Vec::new();
        for i in 0..64 {
            s1w.push((c.rs1v as u32 + i, beta(i)));
            s1w.push((c.a(ab::RAW, i), beta(i)));
        }
        let mut s2w = s1w.clone();
        for i in 0..64 {
            s2w.push((c.a(ab::ANDT, i), beta(i)));
        }
        let s3w: Vec<(u32, u128)> = (0..64).map(|i| (c.a(ab::ANDT, i), beta(i))).collect();
        let s4w = vec![(c.fl(crate::layout::flags_bits::LT), 1)];
        let s5w = vec![(c.fl(crate::layout::flags_bits::LTU), 1)];
        let mut s6w = Vec::new();
        for i in 0..32 {
            s6w.push((c.a(ab::SUM, i), beta(i)));
        }
        s6w.push((c.a(ab::SUM, 31), HI_ONES));
        let s7w: Vec<(u32, u128)> = (0..64).map(|i| (c.fimm(i), beta(i))).collect();
        let s8w = s0.clone();
        let s9w: Vec<(u32, u128)> = (0..64).map(|i| (c.a(ab::LDEXT, i), beta(i))).collect();
        let s10w: Vec<(u32, u128)> = (0..64).map(|i| (c.shift_out as u32 + i, beta(i))).collect();
        let mut s11w = Vec::new();
        for i in 0..64 {
            s11w.push((c.rs1v as u32 + i, beta(i)));
            s11w.push((c.a(ab::RSELT, i), beta(i)));
        }
        let mut s12w = Vec::new();
        for i in 0..32 {
            s12w.push((c.fpc(i), beta(i)));
        }
        s12w.push((one, beta(2)));
        let mut s13w = Vec::new();
        for i in 1..64 {
            s13w.push((c.a(ab::SUM, i), beta(i)));
        }
        let s14w = vec![(one, 32)];
        let s15w: Vec<(u32, u128)> = (0..64).map(|i| (c.a(ab::ECIN, i), beta(i))).collect();
        [s0, s1w, s2w, s3w, s4w, s5w, s6w, s7w, s8w, s9w, s10w, s11w, s12w, s13w, s14w, s15w]
    };
    for (s, w) in src.iter().enumerate() {
        b.row(
            "outmux.selt",
            "Σβ SELT[s] = SELS[s]·W_s",
            vec![(c.a(ab::SELS, s as u32), 1)],
            w.clone(),
            (0..64).map(|i| (c.a(ab::SELT, s as u32 * 64 + i), beta(i))).collect(),
        );
    }
    {
        let mut a = pk(c.a(ab::OUT, 0));
        for s in 0..16u32 {
            a.extend(pk(c.a(ab::SELT, s * 64)));
        }
        b.plin("outmux.out", "Σβ OUT = Σ_s Σβ SELT[s]", a, vec![]);
    }

    S2 { mats: SparseR1cs { rows: b.rows, next_rows: Vec::new() }, reg }
}

fn betas_mapped(base: u32, n: u32) -> Vec<(u32, u128)> {
    (0..n).map(|i| (base + i, beta(i))).collect()
}

/// Evaluate one packed row over z (bits) for the gate/diagnostics.
pub fn eval_row_bits(row: &R1csRow<u128>, z: &[u8]) -> (u128, u128, u128) {
    let dot = |entries: &[(u32, u128)]| -> u128 {
        let mut acc = 0u128;
        for &(col, coef) in entries {
            if z[col as usize] == 1 {
                acc ^= coef;
            }
        }
        acc
    };
    (dot(&row.a), dot(&row.b), dot(&row.c))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kfield;

    #[test]
    fn beta_helpers() {
        assert_eq!(beta(0), 1);
        assert_eq!(beta(127), 1u128 << 127);
        // low-64 ones ⊕ high-64 ones = all ones (K addition is XOR):
        let hi = kfield::sub(u128::MAX, (1u128 << 64) - 1);
        assert_eq!(kfield::add(ONES, hi), u128::MAX);
        assert_eq!(HI_ONES.count_ones(), 32);
    }
}
