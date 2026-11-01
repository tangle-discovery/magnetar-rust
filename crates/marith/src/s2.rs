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
    fn row(
        &mut self,
        name: &'static str,
        id: &'static str,
        a: Vec<(u32, u128)>,
        b: Vec<(u32, u128)>,
        c: Vec<(u32, u128)>,
    ) {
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
        self.rows.push(R1csRow {
            id: idn,
            a,
            b: vec![(one, 1)],
            c,
        });
    }
}

/// β-form of one 64-bit word at base column.
fn pk(base: u32) -> Vec<(u32, u128)> {
    betas_mapped(base, 64)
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
    let mut b = B2 {
        reg: &mut reg,
        rows: Vec::new(),
        one: zc.one,
    };
    let c = cols;
    let one = zc.one;
    let a_rom = c.a_rom;

    // ---- B-operand mux ----
    // [witness-diet DIET#1b] T1/T2 product temps are GONE. s_imm = LOAD+
    // STORE+AUIPC+JSEL+JSELA+JCOMP+RS2ZG is a disjoint-arm selector (each
    // arm lives inside a distinct one-hot class lane, so s_imm ∈ {0,1} on
    // the enforced domain), and RAW is bound by select-equality on both
    // arms: s_imm = 1 → RAW = IMM; s_imm = 0 → RAW = RS2V. Identical
    // accepting projection on the surviving columns (T1/T2 were determined
    // by their rows anyway).
    // [wide-fuzz JALR-imm] JCOMP (class[JALR]·SUBOH[COMPUTE]) is an s_imm
    // arm: the JALR-COMPUTE row's temp is rs1v + imm, so its B-operand is
    // the immediate like any other immediate-form row.
    let s_imm: Vec<(u32, u128)> = vec![
        (c.fclass(class::LOAD), 1),
        (c.fclass(class::STORE), 1),
        (c.fclass(class::AUIPC), 1),
        (c.a(ab::JSEL, 0), 1),
        (c.a(ab::JSELA, 0), 1),
        (c.a(ab::JCOMP, 0), 1),
        (c.a(ab::RS2ZG, 0), 1),
    ];
    let mut s_imm_not = s_imm.clone();
    s_imm_not.push((one, 1));
    b.row(
        "bmux.seleq",
        "s_imm·(Σβ RAW + Σβ IMM) = 0 (s_imm = LOAD+STORE+AUIPC+JSEL+JSELA+JCOMP+RS2ZG)",
        s_imm,
        pk(c.a(ab::RAW, 0))
            .into_iter()
            .chain((0..64).map(|i| (c.fimm(i), beta(i))))
            .collect(),
        vec![],
    );
    b.row(
        "bmux.seleq0",
        "(1⊕s_imm)·(Σβ RAW + Σβ RS2V) = 0 (raw = s_imm ? imm : rs2v)",
        s_imm_not,
        pk(c.a(ab::RAW, 0))
            .into_iter()
            .chain(pk(c.rs2v as u32))
            .collect(),
        vec![],
    );
    // Σβ(B ⊕ RAW) = neg · ONES  (B = RAW ⊕ neg·(2^64−1))
    b.row(
        "bmux.neg",
        "Σβ(B⊕RAW) = neg·ONES (neg = OPOH[SUB]+[SUBW]+[SLT]+[SLTU]+class[BRANCH])",
        vec![
            (c.fopoh(crate::visa::op::SUB), 1),
            (c.fopoh(crate::visa::op::SUBW), 1),
            (c.fopoh(crate::visa::op::SLT), 1),
            (c.fopoh(crate::visa::op::SLTU), 1),
            (c.fclass(class::BRANCH), 1),
        ],
        vec![(one, ONES)],
        (0..64)
            .map(|i| (c.a(ab::B, i), beta(i)))
            .chain((0..64).map(|i| (c.a(ab::RAW, i), beta(i))))
            .collect(),
    );

    // ---- A-operand mux (AUIPC) ----
    // [witness-diet DIET#1b] D1 product temp is GONE; class[AUIPC] is a
    // one-hot class lane, so A is bound by select-equality on both arms:
    // AUIPC → A = PC (low bits), else A = RS1V.
    b.row(
        "amux.seleq",
        "class[AUIPC]·(Σβ A + Σβ PC) = 0",
        vec![(c.fclass(class::AUIPC), 1)],
        (0..64)
            .map(|i| (c.a(ab::A, i), beta(i)))
            .chain((0..32).map(|i| (c.fpc(i), beta(i))))
            .collect(),
        vec![],
    );
    b.row(
        "amux.seleq0",
        "(1⊕class[AUIPC])·(Σβ A + Σβ RS1V) = 0",
        vec![(one, 1), (c.fclass(class::AUIPC), 1)],
        pk(c.a(ab::A, 0))
            .into_iter()
            .chain(pk(c.rs1v as u32))
            .collect(),
        vec![],
    );

    // ---- branch npc pair select into state_out.pc ----
    // [witness-diet DIET#1b] WDEL product temp is GONE. N = state_out.pc ⊕
    // JSEQ ⊕ INC ⊕ JPC ⊕ JPCA is the (former s1 state.out_pc) linear form;
    // OLD forced N = TAKB·(npc_t ⊕ npc_nt). The two select-equality rows
    // bind N directly on both arms of the TAKB bit (the a_rom s1 rows move
    // into these two packed rows' B-sides):
    //   TAKB = 1 → N = npc_t ⊕ npc_nt;  TAKB = 0 → N = 0.
    {
        let mut n_t: Vec<(u32, u128)> = Vec::new();
        let mut n_0: Vec<(u32, u128)> = Vec::new();
        for i in 0..a_rom {
            let base = [
                c.st_out_pc(i),
                c.a(ab::JSEQ, i),
                c.a(ab::INC, i),
                c.a(ab::JPC, i),
                c.a(ab::JPCA, i),
            ];
            for col in base {
                n_t.push((col, beta(i)));
                n_0.push((col, beta(i)));
            }
            n_t.push((c.fnpc_t(i), beta(i)));
            n_t.push((c.fnpc_nt(i), beta(i)));
        }
        b.row(
            "pc.wdel",
            "TAKB·(Σβ N + Σβ NPC_T + Σβ NPC_NT) = 0 (N = state_out.pc⊕JSEQ⊕INC⊕JPC⊕JPCA)",
            vec![(c.a(ab::TAKB, 0), 1)],
            n_t,
            vec![],
        );
        b.row(
            "pc.wdel0",
            "(1⊕TAKB)·Σβ N = 0",
            vec![(one, 1), (c.a(ab::TAKB, 0), 1)],
            n_0,
            vec![],
        );
    }

    // ---- rd write-enable select ----
    b.row(
        "rd.weff",
        "Σβ RDV = WEFF·Σβ OUT",
        vec![(c.fl(crate::layout::flags_bits::WEFF), 1)],
        (0..64).map(|i| (c.a(ab::OUT, i), beta(i))).collect(),
        (0..64).map(|i| (c.rdv as u32 + i, beta(i))).collect(),
    );

    // ---- RSEL packed select (paper's b·D = OUT' form) ----
    // [witness-diet DIET#1b] RSELT product temp is GONE. Source 11 is
    // itself a 2-way data mux (RSELB ? shift_out : rs1v), so OUT on RSEL
    // rows is bound by a GUARDED pair: the conjunction gate RSELG =
    // SELS[11]·RSELB (s1 rsel.rselg; SELS[11] = class[RSEL] by s1
    // sel.class) carries the outer select, then
    //   RSELG → OUT = SHIFT_OUT;  (SELS[11] ⊕ RSELG) → OUT = RS1V.
    // Off RSEL rows both A-sides are 0 (SELS[11] = 0 ⇒ RSELG = 0), so the
    // pair is vacuous exactly where the old seleq[11] row was.
    b.row(
        "outmux.rsel1",
        "RSELG·(Σβ SHIFT_OUT + Σβ OUT) = 0 (RSEL row, RSELB = 1)",
        vec![(c.a(ab::RSELG, 0), 1)],
        pk(c.shift_out as u32)
            .into_iter()
            .chain(pk(c.a(ab::OUT, 0)))
            .collect(),
        vec![],
    );
    b.row(
        "outmux.rsel0",
        "(SELS[11]⊕RSELG)·(Σβ RS1V + Σβ OUT) = 0 (RSEL row, RSELB = 0)",
        vec![(c.a(ab::SELS, 11), 1), (c.a(ab::RSELG, 0), 1)],
        pk(c.rs1v as u32)
            .into_iter()
            .chain(pk(c.a(ab::OUT, 0)))
            .collect(),
        vec![],
    );

    // ---- store copy binds ----
    b.row(
        "store.old",
        "class[STORE]·(Σβ(store_copy.old ⊕ ram_r)) = 0",
        vec![(c.fclass(class::STORE), 1)],
        pk(c.store_old(0))
            .into_iter()
            .chain(pk(c.ram_r as u32))
            .collect(),
        vec![],
    );
    b.row(
        "store.src",
        "class[STORE]·(Σβ(store_copy.src ⊕ rs2v)) = 0",
        vec![(c.fclass(class::STORE), 1)],
        pk(c.store_src(0))
            .into_iter()
            .chain(pk(c.rs2v as u32))
            .collect(),
        vec![],
    );
    // The ABI has32-bit byte addresses. The proof must reject an RV64
    // effective sum outside that space, rather than authenticate its low
    // bits after a host-side cast. Bit witness columns use the independent
    // packing basis, so zero of this packed form fixes every upper bit.
    b.row(
        "memory.addr32",
        "(class[LOAD]+class[STORE])·Σβ_{32≤i<64} SUM_i = 0",
        vec![(c.fclass(class::LOAD), 1), (c.fclass(class::STORE), 1)],
        (32..64).map(|i| (c.a(ab::SUM,i), beta(i))).collect(),
        vec![],
    );
    b.row(
        "store.wa",
        "class[STORE]·(Σβ_{3≤i<32}(ram_wa_i ⊕ SUM_i)) = 0",
        vec![(c.fclass(class::STORE), 1)],
        (3..32u32)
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

    // ---- tape emission ----
    // [witness-diet DIET#1] TAPEP is gone: s1's tape.byte/tape.zero
    // select-equality rows bind TAPE.BYTES to the hasbyte-masked rs2v
    // directly (bit-level over F2); the packed bind is no longer needed.

    // ---- packed out-mux (select-equality): SELS[s]·(W_s ⊕ OUT) = 0,
    // (1 ⊕ Σ_s SELS[s])·OUT = 0. [witness-diet DIET#1] No SELT columns:
    // SELS is one-hot-or-zero on the enforced domain (products/lines of the
    // Shout-bound one-hot class lanes and the eq4-bound OPOH), so the
    // equality rows force OUT to the selected source word (or 0).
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
        // [DIET#1b] source 11 (RSEL: RSELB ? shift_out : rs1v) is bound by
        // outmux.rsel1/rsel0 above — no plain seleq row for it.
        let s11w: Vec<(u32, u128)> = Vec::new();
        // JAL / JALR-COMMIT_SEL link: W_12 = IMM (the ROM constant
        // pc + 4 set at virt build time) — the LUI pattern. The old form
        // (packed PC + beta(2)) constrained the char-2 xor link.
        let s12w: Vec<(u32, u128)> = (0..64).map(|i| (c.fimm(i), beta(i))).collect();
        let mut s13w = Vec::new();
        for i in 1..64 {
            s13w.push((c.a(ab::SUM, i), beta(i)));
        }
        let s14w = vec![(one, 32)];
        let s15w: Vec<(u32, u128)> = (0..64).map(|i| (c.a(ab::ECIN, i), beta(i))).collect();
        [
            s0, s1w, s2w, s3w, s4w, s5w, s6w, s7w, s8w, s9w, s10w, s11w, s12w, s13w, s14w, s15w,
        ]
    };
    for (s, w) in src.iter().enumerate() {
        if s == 11 {
            continue; // [DIET#1b] the RSEL source: outmux.rsel1/rsel0 above
        }
        let mut bside = w.clone();
        for i in 0..64 {
            bside.push((c.a(ab::OUT, i), beta(i)));
        }
        b.row(
            "outmux.seleq",
            "SELS[s]·(Σβ W_s + Σβ OUT) = 0",
            vec![(c.a(ab::SELS, s as u32), 1)],
            bside,
            vec![],
        );
    }
    {
        let mut aside = vec![(one, 1u128)];
        for s in 0..16u32 {
            aside.push((c.a(ab::SELS, s), 1));
        }
        b.row(
            "outmux.zero",
            "(1 + Σ_s SELS[s])·Σβ OUT = 0",
            aside,
            (0..64).map(|i| (c.a(ab::OUT, i), beta(i))).collect(),
            vec![],
        );
    }

    S2 {
        mats: SparseR1cs {
            rows: b.rows,
            next_rows: Vec::new(),
        },
        reg,
    }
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
