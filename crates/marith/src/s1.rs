//! s1 — the GF(2) SIMD R1CS relation over one virtual cycle (C=1). CONSTANT
//! matrices derived from the virtual ISA (docs/VIRTUAL-ISA.md). Every row is
//! registered with a stable id (constraints.rs) and commented with the
//! identity it enforces. v2.1-clean: NO cross-cycle rows — the former
//! Remark-4 next_rows (pc'/halted'/retired') were restructured onto the
//! state tape (state_in/state_out virtual segments + inc.state direct
//! segment); `next_rows` stays empty and mprove's v22 gate rejects any
//! relation that fills it.
//!
//! Identity families (see each row's `identity` text for the exact form):
//! cin bind; 64-bit ripple adder (M1/MACT/CARRY/SUM); logic ANDT; data
//! decodes (ldsel/oh32/tapeoh + eq0 trees WEO/RS2Z) — the instruction
//! decodes op/cond/jalr_sub/ldk are [DIET#2] PRE-DECODED ROM-row (fetch)
//! fields, no witness trees; eq trees EQ12/EQ2Z; compare flags
//! SGN/LT1/LT2/LT/LTU; load window
//! (LSELB) and kind extension (LDEXT); out-mux selects SELS;
//! taken select-equality (TAKJ/TAKB); ecall decode (KINDZ/KINDEQ/EOH/EXIT93/HLATCH);
//! input read (OFFZ/OFFLO/OH32/OHR/ECIN); RSEL selector
//! (RSELBT/RSELB); JALR pc temps (JSEL/JSELA/JPC/JPCA); retired increment
//! RCARRY; tape (LEN/TAPEOH/VALID); binds (VALID/STORE_EN/WEFF/
//! lowbits); v2.1 state tape (state_out transition, state_in binds,
//! inc.state identity).

use crate::cols::Cols;
use crate::constraints::{ConstraintRegistry, S1_ID_BASE};
use crate::layout::flags_bits;
use crate::r1cs::{R1csRow, SparseR1cs, ZCols};
use crate::visa::{alu_bits as ab, class, ecall_kind, jsubc, op, MachineConfig};

struct B1<'a> {
    reg: &'a mut ConstraintRegistry,
    rows: Vec<R1csRow<u8>>,
    next: Vec<R1csRow<u8>>,
    one: u32,
    x0: u32,
}

impl<'a> B1<'a> {
    /// product row: (ΣA)·(ΣB) = C_col over F2.
    fn prod(&mut self, name: &'static str, id: &'static str, a: Vec<u32>, b: Vec<u32>, c: u32) {
        let idn = self.reg.register(S1_ID_BASE, name, id);
        self.rows.push(R1csRow {
            id: idn,
            a: a.into_iter().map(|c| (c, 1u8)).collect(),
            b: b.into_iter().map(|c| (c, 1u8)).collect(),
            c: vec![(c, 1)],
        });
    }
    /// zero-equality row: (ΣA)·(ΣB) = 0 over F2. [witness-diet DIET#1]
    /// The select-equality form: for a one-hot-or-zero selector sel and an
    /// anchor out, sel·(x ⊕ out) = 0 forces out = x when sel = 1; the
    /// zero case (1 ⊕ Σsel)·out = 0 forces out = 0 when no selector fires.
    fn zeq(&mut self, name: &'static str, id: &'static str, a: Vec<u32>, b: Vec<u32>) {
        let idn = self.reg.register(S1_ID_BASE, name, id);
        self.rows.push(R1csRow {
            id: idn,
            a: a.into_iter().map(|c| (c, 1u8)).collect(),
            b: b.into_iter().map(|c| (c, 1u8)).collect(),
            c: vec![],
        });
    }
    /// linear row: Σa = Σc (B side = the one column).
    fn lin(&mut self, name: &'static str, id: &'static str, a: Vec<u32>, c: Vec<u32>) {
        let idn = self.reg.register(S1_ID_BASE, name, id);
        self.rows.push(R1csRow {
            id: idn,
            a: a.into_iter().map(|c| (c, 1u8)).collect(),
            b: vec![(self.one, 1)],
            c: c.into_iter().map(|c| (c, 1u8)).collect(),
        });
    }
    /// x bit column (byte n < 32, bit i).
    fn xcol(&self, n: u32, i: u32) -> u32 {
        self.x0 + 8 * n + i
    }
}

pub struct S1 {
    pub mats: SparseR1cs<u8>,
    pub reg: ConstraintRegistry,
    pub one_col: u32,
}

/// Build the s1 relation.
pub fn build_s1(cols: &Cols, cfg: &MachineConfig, zc: &ZCols) -> S1 {
    // Machine-config gating: families whose class(es) are all disabled are
    // omitted (the machine-config hash covers the serialized matrices). The
    // shared datapath families (adder, eq trees, cmp, decodes) are always
    // emitted — they serve every class. Emitted row counts therefore depend
    // only on (a_rom, MachineConfig), verified by the determinism test.
    let _ = (
        cfg.has_ecall,
        cfg.has_jalr,
        cfg.has_rsel,
        cfg.has_load,
        cfg.has_store,
        cfg.has_branch,
        cfg.has_jal,
    );
    let mut reg = ConstraintRegistry::new();
    let mut b = B1 {
        reg: &mut reg,
        rows: Vec::new(),
        next: Vec::new(),
        one: zc.one,
        x0: zc.x0,
    };
    let c = cols;
    let one = zc.one;
    let a_rom = c.a_rom;

    // ---------- cin ----------
    b.lin(
        "cin.bind",
        "CIN = OPOH[SUB]+OPOH[SUBW]+OPOH[SLT]+OPOH[SLTU]+class[BRANCH]",
        vec![
            c.a(ab::CIN, 0),
            c.fopoh(op::SUB),
            c.fopoh(op::SUBW),
            c.fopoh(op::SLT),
            c.fopoh(op::SLTU),
            c.fclass(class::BRANCH),
        ],
        vec![],
    );

    // ---------- ripple adder ----------
    for i in 0..64u32 {
        let (ai, bi) = (c.a(ab::A, i), c.a(ab::B, i));
        let cin_i = c.carry_in(i);
        b.prod(
            "adder.maj_ab",
            "M1_i = A_i·B_i",
            vec![ai],
            vec![bi],
            c.a(ab::M1, i),
        );
        b.prod(
            "adder.maj_c",
            "MACT_i = c_i·(A_i⊕B_i)",
            vec![cin_i],
            vec![ai, bi],
            c.a(ab::MACT, i),
        );
        b.lin(
            "adder.carry",
            "c_{i+1} = M1_i ⊕ MACT_i",
            vec![c.a(ab::CARRY, i), c.a(ab::M1, i), c.a(ab::MACT, i)],
            vec![],
        );
        b.lin(
            "adder.sum",
            "SUM_i = A_i ⊕ B_i ⊕ c_i",
            vec![c.a(ab::SUM, i), ai, bi, cin_i],
            vec![],
        );
    }

    // ---------- logic ----------
    for i in 0..64u32 {
        b.prod(
            "logic.and",
            "ANDT_i = rs1v_i·RAW_i",
            vec![c.rs1v as u32 + i],
            vec![c.a(ab::RAW, i)],
            c.a(ab::ANDT, i),
        );
    }

    // ---------- decodes ----------
    // [witness-diet DIET#2, s13-gen2 2026-10-27] the four
    // instruction-derived one-hot decodes (OPOH/CONDOH/SUBOH/LDKOH + their
    // eq-trees, 120 witness bits) are GONE: the one-hots are pre-decoded
    // fields of the PUBLIC ROM row (fetch columns via Cols::fopoh/fcondoh/
    // fsuboh/fldkoh, Shout-authenticated against cm_rom) — the paper's own
    // layout (SS5.4 l.1564-1567). The gated forms are pre-decoded GATED
    // (condoh = class[BRANCH]·eq3(cond) etc., exact functions of the
    // serialized row bits), so every consumer reads them directly and the
    // eq-decode trees die with their witness columns. LDSEL (24 bits) stays:
    // it decodes the SUM low bits = DATA, not ROM.
    // LDSEL (3-bit SUM low bits), gated by class[LOAD].
    for k in 0..8u32 {
        let leaf = |b: &B1, j: u32| -> Vec<u32> {
            if (k >> j) & 1 == 1 {
                vec![c.a(ab::SUM, j)]
            } else {
                vec![b.one, c.a(ab::SUM, j)]
            }
        };
        let (l0, l1, l2) = (leaf(&b, 0), leaf(&b, 1), leaf(&b, 2));
        let t0 = c.a(ab::LDSEL_TREE, k * 2);
        let t1 = c.a(ab::LDSEL_TREE, k * 2 + 1);
        b.prod("ldsel.n0", "n0 = l0·l1", l0, l1, t0);
        b.prod("ldsel.n1", "eq3 = n0·l2", vec![t0], l2, t1);
        b.prod(
            "ldsel.root",
            "LDSEL[k] = class[LOAD]·eq3(SUM[0:3],k)",
            vec![c.fclass(class::LOAD)],
            vec![t1],
            c.a(ab::LDSEL, k),
        );
    }
    // WEO / RS2Z eq0 trees (leaves 1⊕bit over 5 bits; 4 nodes).
    {
        let rd = [c.frd(0), c.frd(1), c.frd(2), c.frd(3), c.frd(4)];
        eq0_tree(
            &mut b,
            "weo.node",
            "eq5(rd,0) prefix-AND node",
            &rd,
            c.a(ab::WEO, 0),
        );
        let rs2 = [c.frs2(0), c.frs2(1), c.frs2(2), c.frs2(3), c.frs2(4)];
        eq0_tree(
            &mut b,
            "rs2z.node",
            "eq5(rs2,0) prefix-AND node",
            &rs2,
            c.a(ab::RS2Z, 0),
        );
    }
    b.prod(
        "rs2zg",
        "RS2ZG = eq5(rs2,0)·(class[ALU]+class[OPW])",
        vec![c.a(ab::RS2Z, 3)],
        vec![c.fclass(class::ALU), c.fclass(class::OPW)],
        c.a(ab::RS2ZG, 0),
    );

    // ---------- eq trees ----------
    {
        let leaf = |i: u32| vec![one, c.rs1v as u32 + i, c.rs2v as u32 + i];
        let mut prev = c.a(ab::EQ12, 0);
        b.prod("eq12.n0", "n0 = l0·l1", leaf(0), leaf(1), prev);
        for k in 1..63u32 {
            let nk = c.a(ab::EQ12, k);
            b.prod(
                "eq12.nk",
                "n_k = n_{k-1}·l_{k+1}",
                vec![prev],
                leaf(k + 1),
                nk,
            );
            prev = nk;
        }
        b.lin(
            "eq12.root",
            "flags.EQ = eq(rs1v,rs2v)",
            vec![prev],
            vec![c.fl(flags_bits::EQ)],
        );
    }
    {
        let leaf = |i: u32| vec![one, c.rs2v as u32 + i];
        let mut prev = c.a(ab::EQ2Z, 0);
        b.prod("eq2z.n0", "n0 = l0·l1", leaf(0), leaf(1), prev);
        for k in 1..63u32 {
            let nk = c.a(ab::EQ2Z, k);
            b.prod(
                "eq2z.nk",
                "n_k = n_{k-1}·l_{k+1}",
                vec![prev],
                leaf(k + 1),
                nk,
            );
            prev = nk;
        }
    }

    // ---------- compare flags ----------
    // The sign-difference bit reads the TRUE second operand (RAW = imm on
    // immediate-form rows, rs2v otherwise). Found by the fresh-ELF battery:
    // SLTI with a negative immediate compared the register-port value
    // (x0 = 0 on imm rows) instead of the sign-extended immediate, so
    // `rd = (rs1 <s imm)` was proven wrong for every negative imm.
    b.lin(
        "cmp.sgn",
        "SGN = rs1v_63 ⊕ RAW_63  (raw = s_imm ? imm : rs2v)",
        vec![c.a(ab::SGN, 0), c.rs1v as u32 + 63, c.a(ab::RAW, 63)],
        vec![],
    );
    b.prod(
        "cmp.lt1",
        "LT1 = SGN·rs1v_63",
        vec![c.a(ab::SGN, 0)],
        vec![c.rs1v as u32 + 63],
        c.a(ab::LT1, 0),
    );
    b.prod(
        "cmp.lt2",
        "LT2 = (1⊕SGN)·(1⊕COUT)",
        vec![one, c.a(ab::SGN, 0)],
        vec![one, c.a(ab::CARRY, 63)],
        c.a(ab::LT2, 0),
    );
    b.lin(
        "cmp.lt",
        "flags.LT = LT1 ⊕ LT2",
        vec![c.fl(flags_bits::LT), c.a(ab::LT1, 0), c.a(ab::LT2, 0)],
        vec![],
    );
    b.lin(
        "cmp.ltu",
        "flags.LTU = 1 ⊕ COUT",
        vec![c.fl(flags_bits::LTU), one, c.a(ab::CARRY, 63)],
        vec![],
    );

    // ---------- loads ----------
    // [witness-diet DIET#1] select-equality: LDSEL is an exact-one eq-decode
    // of the SUM low bits (eq3 tree above), so LSELB is forced to equal the
    // selected ram_r window bit (in range) or 0 (misaligned k+j ≥ 8, the
    // x source does not exist). No LDSELPT product columns.
    for j in 0..8u32 {
        for i in 0..8u32 {
            let bit = 8 * j + i;
            for k in 0..8u32 {
                if k + j < 8 {
                    b.zeq(
                        "load.window",
                        "LDSEL[k]·(ram_r_{8(k+j)+i} ⊕ LSELB_b) = 0",
                        vec![c.a(ab::LDSEL, k)],
                        vec![c.ram_r as u32 + 8 * (k + j) + i, c.a(ab::LSELB, bit)],
                    );
                } else {
                    // k+j ≥ 8 only for misaligned loads (fault ⇒ unprovable):
                    // force LSELB = 0 when the OOB lane is selected (x = 0).
                    b.zeq(
                        "load.window0",
                        "LDSEL[k]·LSELB_b = 0 (misaligned, x = 0)",
                        vec![c.a(ab::LDSEL, k)],
                        vec![c.a(ab::LSELB, bit)],
                    );
                }
            }
        }
    }
    let kinds: [(u32, bool); 7] = [
        (1, true),
        (2, true),
        (4, true),
        (8, true),
        (1, false),
        (2, false),
        (4, false),
    ];
    // [witness-diet DIET#1] select-equality: LDKOH is an exact-one eq-decode
    // of the ldk field, so LDEXT is forced to equal the selected extension
    // EXT_{κ,b}(LSELB) (sign/zero extension of the window). No LDPT columns.
    for bbit in 0..64u32 {
        for (kap, (w, s)) in kinds.iter().enumerate() {
            let w8 = 8 * w;
            let mut ext: Vec<u32> = if bbit < w8 {
                vec![c.a(ab::LSELB, bbit)]
            } else if *s {
                vec![c.a(ab::LSELB, w8 - 1)]
            } else {
                vec![]
            };
            ext.push(c.a(ab::LDEXT, bbit));
            b.zeq(
                "load.kindext",
                "LDKOH[κ]·(EXT_{κ,b}(LSELB) ⊕ LDEXT_b) = 0",
                vec![c.fldkoh(kap as u32)],
                ext,
            );
        }
    }

    // ---------- out-mux selects ----------
    b.prod(
        "sel.addsub",
        "SELS[0] = ALU·(OPOH[ADD]+OPOH[SUB])",
        vec![c.fclass(class::ALU)],
        vec![c.fopoh(op::ADD), c.fopoh(op::SUB)],
        c.a(ab::SELS, 0),
    );
    let slot_op: [(u32, u32); 5] = [
        (1, op::XOR),
        (2, op::OR),
        (3, op::AND),
        (4, op::SLT),
        (5, op::SLTU),
    ];
    for (slot, opc) in slot_op {
        b.prod(
            "sel.aluop",
            "SELS[s] = ALU·OPOH[op]",
            vec![c.fclass(class::ALU)],
            vec![c.fopoh(opc)],
            c.a(ab::SELS, slot),
        );
    }
    b.lin(
        "sel.opw",
        "SELS[6] = class[OPW]",
        vec![c.a(ab::SELS, 6), c.fclass(class::OPW)],
        vec![],
    );
    // [witness-diet DIET#1b] the PASS select temp TAKP[6] (ALU·OPOH[PASS])
    // is GONE; SELS[7] is bound by a class[ALU] case split (op = PASS can
    // occur off-ALU in the ROM, so the conjunction is load-bearing):
    //   ALU row → SELS[7] = OPOH[PASS];  non-ALU row → SELS[7] = class[LUI].
    b.zeq(
        "sel.imm1",
        "class[ALU]·(SELS[7] ⊕ class[LUI] ⊕ OPOH[PASS]) = 0",
        vec![c.fclass(class::ALU)],
        vec![c.a(ab::SELS, 7), c.fclass(class::LUI), c.fopoh(op::PASS)],
    );
    b.zeq(
        "sel.imm0",
        "(1⊕class[ALU])·(SELS[7] ⊕ class[LUI]) = 0",
        vec![one, c.fclass(class::ALU)],
        vec![c.a(ab::SELS, 7), c.fclass(class::LUI)],
    );
    let slot_class: [(u32, u32); 4] = [
        (8, class::AUIPC),
        (9, class::LOAD),
        (10, class::SHIFTI),
        (11, class::RSEL),
    ];
    for (slot, cls) in slot_class {
        b.lin(
            "sel.class",
            "SELS[s] = class[c]",
            vec![c.a(ab::SELS, slot), c.fclass(cls)],
            vec![],
        );
    }
    b.lin(
        "sel.jal",
        "SELS[12] = class[JAL] ⊕ JSEL",
        vec![c.a(ab::SELS, 12), c.fclass(class::JAL), c.a(ab::JSEL, 0)],
        vec![],
    );
    b.prod(
        "sel.jalr_c",
        "SELS[13] = class[JALR]·SUBOH[COMPUTE]",
        vec![c.fclass(class::JALR)],
        vec![c.fsuboh(jsubc::COMPUTE)],
        c.a(ab::SELS, 13),
    );
    b.prod(
        "sel.ec_k1",
        "SELS[14] = class[ECALL]·EOH[GET_LEN]",
        vec![c.fclass(class::ECALL)],
        vec![c.fl(flags_bits::ECALL_OH + ecall_kind::GET_LEN)],
        c.a(ab::SELS, 14),
    );
    b.prod(
        "sel.ec_k2",
        "SELS[15] = class[ECALL]·EOH[READ_INPUT]",
        vec![c.fclass(class::ECALL)],
        vec![c.fl(flags_bits::ECALL_OH + ecall_kind::READ_INPUT)],
        c.a(ab::SELS, 15),
    );

    // ---------- taken ----------
    // [witness-diet DIET#1b] TAKP product temps are GONE. OLD:
    // TAKEN = Σ_{k<6} CONDOH[k]·flag_k ⊕ class[JAL] ⊕ ALU·OPOH[PASS] ⊕ TAKJ
    //         ⊕ EXIT93 ⊕ class[FAULT]
    // with T := TAKEN ⊕ class[JAL] ⊕ TAKJ ⊕ EXIT93 ⊕ class[FAULT] (a linear
    // form), select-equality binds T on each arm of the disjoint selector
    // {CONDOH[0..6), class[ALU]} (CONDOH is class[BRANCH]-gated, ALU is a
    // one-hot class lane): cond arm → T = flag_k; ALU → T = OPOH[PASS];
    // no arm → T = 0. Identical accepting projection (each TAKP bit was
    // determined by its row anyway).
    {
        let flags6: [(u32, bool); 6] = [
            (flags_bits::EQ, false),
            (flags_bits::EQ, true),
            (flags_bits::LT, false),
            (flags_bits::LT, true),
            (flags_bits::LTU, false),
            (flags_bits::LTU, true),
        ];
        // T-form (B-side of every row below): TAKEN ⊕ JAL ⊕ TAKJ ⊕ EXIT93 ⊕ FAULT.
        let tform = vec![
            c.fl(flags_bits::TAKEN),
            c.fclass(class::JAL),
            c.a(ab::TAKJ, 0),
            c.a(ab::EXIT93, 0),
            c.fclass(class::FAULT),
        ];
        for (k, (fb, neg)) in flags6.iter().enumerate() {
            let mut bside = if *neg {
                vec![one, c.fl(*fb)]
            } else {
                vec![c.fl(*fb)]
            };
            bside.extend(tform.iter().copied());
            b.zeq(
                "taken.eq",
                "CONDOH[k]·(condflag_k ⊕ T) = 0 (T = TAKEN⊕JAL⊕TAKJ⊕EXIT93⊕FAULT)",
                vec![c.fcondoh(k as u32)],
                bside,
            );
        }
        b.zeq(
            "taken.alu",
            "class[ALU]·(T ⊕ OPOH[PASS]) = 0",
            vec![c.fclass(class::ALU)],
            {
                let mut bside = tform.clone();
                bside.push(c.fopoh(op::PASS));
                bside
            },
        );
        let mut zero_side = vec![one, c.fclass(class::ALU)];
        for k in 0..6u32 {
            zero_side.push(c.fcondoh(k));
        }
        b.zeq(
            "taken.zero",
            "(1⊕Σ_{k<6}CONDOH[k]⊕class[ALU])·T = 0",
            zero_side,
            tform,
        );
        b.prod(
            "takj",
            "TAKJ = class[JALR]·(SUBOH[CSEL]+SUBOH[CADD])",
            vec![c.fclass(class::JALR)],
            vec![c.fsuboh(jsubc::COMMIT_SEL), c.fsuboh(jsubc::COMMIT_ADD)],
            c.a(ab::TAKJ, 0),
        );
        b.prod(
            "takb",
            "TAKB = TAKEN·(class[BRANCH]+class[JAL]+class[ECALL])",
            vec![c.fl(flags_bits::TAKEN)],
            vec![
                c.fclass(class::BRANCH),
                c.fclass(class::JAL),
                c.fclass(class::ECALL),
            ],
            c.a(ab::TAKB, 0),
        );
    }

    // ---------- ecall ----------
    {
        let leaf = |i: u32| vec![one, c.rs1v as u32 + 7 + i];
        let mut prev = c.a(ab::KINDZ, 0);
        b.prod("kindz.n0", "n0 = l0·l1", leaf(0), leaf(1), prev);
        for k in 1..56u32 {
            let nk = c.a(ab::KINDZ, k);
            b.prod(
                "kindz.nk",
                "n_k = n_{k-1}·l_{k+1}",
                vec![prev],
                leaf(k + 1),
                nk,
            );
            prev = nk;
        }
        for (k, val) in [1u32, 2, 3, 93].iter().enumerate() {
            let leaf = |i: u32| -> Vec<u32> {
                if (val >> i) & 1 == 1 {
                    vec![c.rs1v as u32 + i]
                } else {
                    vec![one, c.rs1v as u32 + i]
                }
            };
            let mut prev = c.a(ab::KINDEQ, 6 * k as u32);
            b.prod("kindeq.n0", "n0 = l0·l1", leaf(0), leaf(1), prev);
            for j in 1..6u32 {
                let nj = c.a(ab::KINDEQ, 6 * k as u32 + j);
                b.prod(
                    "kindeq.nk",
                    "n_j = n_{j-1}·l_{j+1}",
                    vec![prev],
                    leaf(j + 1),
                    nj,
                );
                prev = nj;
            }
            b.prod(
                "ecall.eoh",
                "EOH[k] = class[ECALL]·eq7(low7 rs1v, val)",
                vec![c.fclass(class::ECALL)],
                vec![prev],
                c.fl(flags_bits::ECALL_OH + 1 + k as u32),
            );
        }
        b.prod(
            "ecall.exit93",
            "EXIT93 = EOH[EXIT]·eq(rs2v,0)",
            vec![c.fl(flags_bits::ECALL_OH + ecall_kind::EXIT)],
            vec![c.a(ab::EQ2Z, 62)],
            c.a(ab::EXIT93, 0),
        );
        b.prod(
            "ecall.hlatch",
            "HLATCH = (1⊕halted)·EXIT93",
            vec![one, c.fl(flags_bits::HALTED)],
            vec![c.a(ab::EXIT93, 0)],
            c.a(ab::HLATCH, 0),
        );
        let leaf = |i: u32| vec![one, c.rs2v as u32 + 6 + i];
        let mut prev = c.a(ab::OFFZ, 0);
        b.prod("offz.n0", "n0 = l0·l1", leaf(0), leaf(1), prev);
        for k in 1..57u32 {
            let nk = c.a(ab::OFFZ, k);
            b.prod(
                "offz.nk",
                "n_k = n_{k-1}·l_{k+1}",
                vec![prev],
                leaf(k + 1),
                nk,
            );
            prev = nk;
        }
        b.prod(
            "ecall.offlo",
            "OFFLO = (1⊕rs2v_5)·OFFZ_root",
            vec![one, c.rs2v as u32 + 5],
            vec![prev],
            c.a(ab::OFFLO, 0),
        );
        for k in 0..32u32 {
            let leaf = |bb: &B1, j: u32| -> Vec<u32> {
                if (k >> j) & 1 == 1 {
                    vec![c.rs2v as u32 + j]
                } else {
                    vec![bb.one, c.rs2v as u32 + j]
                }
            };
            let (l0, l1) = (leaf(&b, 0), leaf(&b, 1));
            let (l2, l3, l4) = (leaf(&b, 2), leaf(&b, 3), leaf(&b, 4));
            let t0 = c.a(ab::OH32_TREE, k * 4);
            let t1 = c.a(ab::OH32_TREE, k * 4 + 1);
            let t2 = c.a(ab::OH32_TREE, k * 4 + 2);
            let t3 = c.a(ab::OH32_TREE, k * 4 + 3);
            b.prod("oh32.n0", "n0 = l0·l1", l0, l1, t0);
            b.prod("oh32.n1", "n1 = n0·l2", vec![t0], l2, t1);
            b.prod("oh32.n2", "n2 = n1·l3", vec![t1], l3, t2);
            b.prod("oh32.n3", "eq5 = n2·l4", vec![t2], l4, t3);
            b.lin(
                "oh32.root",
                "OH32[k] = eq5(off low5,k)",
                vec![t3],
                vec![c.a(ab::OH32, k)],
            );
            b.prod(
                "ecall.ohr",
                "OHR[k] = OFFLO·OH32[k]",
                vec![c.a(ab::OFFLO, 0)],
                vec![c.a(ab::OH32, k)],
                c.a(ab::OHR, k),
            );
        }
        // [witness-diet DIET#1] select-equality: OHR = OFFLO·OH32 is a
        // one-hot-OR-ZERO selector (exact-one when OFFLO = 1, all-zero when
        // the offset ≥ 32). ECIN is forced to the selected input byte bit
        // (in range), to 0 on the OOB lanes (x = 0 beyond 32 bytes), and to
        // 0 when OFFLO = 0 (the zero case). No OFFP product columns.
        for j in 0..8u32 {
            for i in 0..8u32 {
                let bit = 8 * j + i;
                for k in 0..32u32 {
                    if k + j < 32 {
                        b.zeq(
                            "ecall.window",
                            "OHR[k]·(x_{k+j,i} ⊕ ECIN_b) = 0",
                            vec![c.a(ab::OHR, k)],
                            vec![b.xcol(k + j, i), c.a(ab::ECIN, bit)],
                        );
                    } else {
                        b.zeq(
                            "ecall.window0",
                            "OHR[k]·ECIN_b = 0 (x zero beyond 32 bytes)",
                            vec![c.a(ab::OHR, k)],
                            vec![c.a(ab::ECIN, bit)],
                        );
                    }
                }
                let mut zero_side = vec![b.one];
                for k in 0..32u32 {
                    zero_side.push(c.a(ab::OHR, k));
                }
                b.zeq(
                    "ecall.zero",
                    "(1 ⊕ Σ_k OHR[k])·ECIN_b = 0",
                    zero_side,
                    vec![c.a(ab::ECIN, bit)],
                );
            }
        }
    }

    // ---------- rsel ----------
    {
        // Steps j=0..3 carry amount 2^j, which the D2rev encoding places on
        // hhi LANE 2^j (lane = amount & 15): the selector is shamt bit j,
        // read from the tmp cell through the rs2 port (D4).
        for j in 0..4u32 {
            b.prod(
                "rsel.hhi",
                "RSELBT[j] = HHI[2^j]·rs2v[j]",
                vec![c.fhhi(1 << j)],
                vec![c.rs2v as u32 + j],
                c.a(ab::RSELBT, j),
            );
        }
        b.prod(
            "rsel.amt1",
            "RSELBT[4] = (Σhlo≡1 mod4)·rs2v[4]",
            vec![c.fhlo(1), c.fhlo(5), c.fhlo(9), c.fhlo(13)],
            vec![c.rs2v as u32 + 4],
            c.a(ab::RSELBT, 4),
        );
        b.prod(
            "rsel.amt2",
            "RSELBT[5] = (Σhlo≡2 mod4)·rs2v[5]",
            vec![c.fhlo(2), c.fhlo(6), c.fhlo(10), c.fhlo(14)],
            vec![c.rs2v as u32 + 5],
            c.a(ab::RSELBT, 5),
        );
        b.lin(
            "rsel.b",
            "RSELB = Σ RSELBT",
            vec![
                c.a(ab::RSELB, 0),
                c.a(ab::RSELBT, 0),
                c.a(ab::RSELBT, 1),
                c.a(ab::RSELBT, 2),
                c.a(ab::RSELBT, 3),
                c.a(ab::RSELBT, 4),
                c.a(ab::RSELBT, 5),
            ],
            vec![],
        );
        // [witness-diet DIET#1b] the guarded out-mux arm gate (source 11 is
        // itself the RSELB mux; RSELB can only fire on RSEL rows via the
        // ROM lane gates, but the constraint-visible guard is SELS[11] =
        // class[RSEL], so the conjunction is pinned explicitly): RSELG
        // carries the outer select for s2 outmux.rsel1/rsel0.
        b.prod(
            "rsel.rselg",
            "RSELG = SELS[11]·RSELB",
            vec![c.a(ab::SELS, 11)],
            vec![c.a(ab::RSELB, 0)],
            c.a(ab::RSELG, 0),
        );
    }

    // ---------- jalr pc temps ----------
    b.prod(
        "jalr.jsel",
        "JSEL = class[JALR]·SUBOH[CSEL]",
        vec![c.fclass(class::JALR)],
        vec![c.fsuboh(jsubc::COMMIT_SEL)],
        c.a(ab::JSEL, 0),
    );
    b.prod(
        "jalr.jsela",
        "JSELA = class[JALR]·SUBOH[CADD]",
        vec![c.fclass(class::JALR)],
        vec![c.fsuboh(jsubc::COMMIT_ADD)],
        c.a(ab::JSELA, 0),
    );
    // JALR next-pc plumbing: COMPUTE goes to pc+1 (increment chain); COMMIT
    // rows carry the DYNAMIC target micro-pc (witness DTGT2; bound by the
    // Shout dynamic-lookup, spec Q2 — TODO(question), not in s1/s2).
    b.prod(
        "jalr.jcomp",
        "JCOMP = class[JALR]·SUBOH[COMPUTE]",
        vec![c.fclass(class::JALR)],
        vec![c.fsuboh(jsubc::COMPUTE)],
        c.a(ab::JCOMP, 0),
    );
    // PCINC chain: c_{i+1} = pc_i·c_i with c_0 = 1 (pc+1 carries).
    b.prod(
        "jalr.pcinc0",
        "PCINC[0] = pc_0 (cin = 1)",
        vec![c.pc as u32],
        vec![one],
        c.a(ab::PCINC, 0),
    );
    for i in 1..a_rom {
        b.prod(
            "jalr.pcinc",
            "PCINC[i] = pc_i·PCINC[i-1]",
            vec![c.pc as u32 + i],
            vec![c.a(ab::PCINC, i - 1)],
            c.a(ab::PCINC, i),
        );
    }
    for i in 0..a_rom {
        let cin = if i == 0 { one } else { c.a(ab::PCINC, i - 1) };
        b.lin(
            "jalr.dtgt1",
            "DTGT1_i = pc_i ⊕ c_i  (pc+1)",
            vec![c.a(ab::DTGT1, i), c.pc as u32 + i, cin],
            vec![],
        );
        b.prod(
            "jalr.jseq",
            "JSEQ_i = RETNE·npc_nt_i (final non-JALR row → ROM npc)",
            vec![c.a(ab::RETNE, 0)],
            vec![c.fnpc_nt(i)],
            c.a(ab::JSEQ, i),
        );
        b.prod(
            "jalr.inc",
            "INC_i = INCG·DTGT1_i (non-final non-HALT row → pc+1)",
            vec![c.a(ab::INCG, 0)],
            vec![c.a(ab::DTGT1, i)],
            c.a(ab::INC, i),
        );
        b.prod(
            "jalr.jpca",
            "JPCA_i = (JSEL∨JSELA)·DTGT2_i (dynamic commit target)",
            vec![c.a(ab::JSEL, 0), c.a(ab::JSELA, 0)],
            vec![c.a(ab::DTGT2, i)],
            c.a(ab::JPCA, i),
        );
        b.prod(
            "jalr.jpc",
            "JPC_i = class[HALT]·pc_i (HALT self-latch)",
            vec![c.fclass(class::HALT)],
            vec![c.pc as u32 + i],
            c.a(ab::JPC, i),
        );
    }
    b.prod(
        "pc.retne",
        "RETNE = (1⊕class[JALR])·RETIRE",
        vec![one, c.fclass(class::JALR)],
        vec![c.fretire()],
        c.a(ab::RETNE, 0),
    );
    b.prod(
        "pc.incg",
        "INCG = (1⊕RETIRE)·(1⊕class[HALT])",
        vec![one, c.fretire()],
        vec![one, c.fclass(class::HALT)],
        c.a(ab::INCG, 0),
    );

    // ---------- retired increment ----------
    b.prod(
        "ret.c0",
        "RCARRY[0] = retired_0·RETIRE",
        vec![c.fl_retired(0)],
        vec![c.fretire()],
        c.a(ab::RCARRY, 0),
    );
    for i in 1..32u32 {
        b.prod(
            "ret.ci",
            "RCARRY[i] = retired_i·RCARRY[i-1]",
            vec![c.fl_retired(i)],
            vec![c.a(ab::RCARRY, i - 1)],
            c.a(ab::RCARRY, i),
        );
    }

    // ---------- store exclusion ([repr stage 2]) ----------
    // A guest STORE whose 30-bit aligned address lands in the output
    // window (bit 29 set, bits 20..28 zero) would let a malicious guest
    // XOR-correct the window and separate the claimed `out` from the
    // emission stream — the window is machine-reserved. The executor
    // faults the same class (Fault::StoreToOutput).
    {
        let wa29 = c.ram_wa as u32 + 29;
        let mut prev = wa29;
        for i in (20..29u32).rev() {
            let t = c.a(ab::WEX, i - 20);
            b.prod(
                "store.excl",
                "WEX_i = prev·(1⊕wa_i) (the window-indicator tree)",
                vec![prev],
                vec![b.one, c.ram_wa as u32 + i],
                t,
            );
            prev = t;
        }
        b.zeq(
            "store.excl",
            "class[STORE]·WEX_28 = 0 (guest stores stay outside the window)",
            vec![c.fclass(class::STORE)],
            vec![prev],
        );
    }

    // ---------- emit store ([repr stage 2] the output channel) ----------
    // ECALL-3's emission is a byte-granular sub-word store into the output
    // window at word OUT_BASE + (λ>>3): the s1 rows here bind the store's
    // X = (old ‖ src) inputs; the ROUTER (§5.4 identity, widths 1..=8)
    // places the lanes [0, w); the state telescope binds λ_final = |out|
    // and carries the pending word H; the OWT (mprove) binds the window's
    // final content to the public `out` fold. No tape segment, no EQM.
    {
        let emit3 = c.fl(flags_bits::ECALL_OH + ecall_kind::WRITE_OUTPUT);
        // n decode: TAPEOH[k-1] = emit3·eq4(EC_A1[0:4], k) for k=1..=8 —
        // the emission-length one-hot (the retired tapeoh rows, retargeted
        // from the dead tape segment to the EC_A1 third port; the length
        // itself needs no s1 row — the decode IS the pin).
        for kk in 1..9u32 {
            let slot = kk - 1;
            let leaf = |bb: &B1, j: u32| -> Vec<u32> {
                if (kk >> j) & 1 == 1 {
                    vec![c.a(ab::EC_A1, j)]
                } else {
                    vec![bb.one, c.a(ab::EC_A1, j)]
                }
            };
            let (l0, l1) = (leaf(&b, 0), leaf(&b, 1));
            let (l2, l3) = (leaf(&b, 2), leaf(&b, 3));
            let t0 = c.a(ab::TAPEOH_TREE, slot * 3);
            let t1 = c.a(ab::TAPEOH_TREE, slot * 3 + 1);
            let t2 = c.a(ab::TAPEOH_TREE, slot * 3 + 2);
            b.prod("emit.oh8n0", "n0 = l0·l1", l0, l1, t0);
            b.prod("emit.oh8n1", "n1 = n0·l2", vec![t0], l2, t1);
            b.prod("emit.oh8n2", "eq4 = n1·l3", vec![t1], l3, t2);
            b.prod(
                "emit.oh8n",
                "TAPEOH[slot] = emit3·eq4(n,k)",
                vec![emit3],
                vec![t2],
                c.a(ab::TAPEOH, slot),
            );
        }
        // OHN_i := [i < n] as a LINEAR FORM (the retired hasbyte pattern):
        // Σ_{slots ≥ i} TAPEOH[slot] (slot k-1 holds [n = k]).
        let ohn = |i: u32| -> Vec<u32> {
            let mut v: Vec<u32> = Vec::new();
            for slot in i..8u32 {
                v.push(c.a(ab::TAPEOH, slot));
            }
            v
        };
        // a decode: OH8A[a'] = emit3·eq3(state_in.λ[0:3], a').
        for ap in 0..8u32 {
            let leaf = |bb: &B1, j: u32| -> Vec<u32> {
                if (ap >> j) & 1 == 1 {
                    vec![c.st_in_lam(j)]
                } else {
                    vec![bb.one, c.st_in_lam(j)]
                }
            };
            let (l0, l1) = (leaf(&b, 0), leaf(&b, 1));
            let l2 = leaf(&b, 2);
            let t0 = c.a(ab::OH8A_TREE, ap * 2);
            let t1 = c.a(ab::OH8A_TREE, ap * 2 + 1);
            b.prod("emit.oh8a0", "t0 = l0·l1", l0, l1, t0);
            b.prod("emit.oh8a1", "eq3 = t0·l2", vec![t0], l2, t1);
            b.prod(
                "emit.oh8a",
                "OH8A[a'] = emit3·eq3(λ[0:3],a')",
                vec![emit3],
                vec![t1],
                c.a(ab::OH8A, ap),
            );
        }
        // window indicator: OHW_b = [a ≤ b < a+n ∧ b < 8], bound per
        // (a', i) pair by OH8A[a']·(OHW[a'+i] ⊕ OHN_i) and zeroed below a.
        for ap in 0..8u32 {
            for i in 0..8u32 {
                if ap + i < 8 {
                    let mut bform = vec![c.a(ab::OHW, ap + i)];
                    bform.extend(ohn(i).iter().copied());
                    b.zeq(
                        "emit.ohw",
                        "OH8A[a']·(OHW[a'+i] ⊕ OHN_i) = 0",
                        vec![c.a(ab::OH8A, ap)],
                        bform,
                    );
                }
            }
            for bb in 0..ap {
                b.zeq(
                    "emit.ohw0",
                    "OH8A[a']·OHW_b = 0 (b < a)",
                    vec![c.a(ab::OH8A, ap)],
                    vec![c.a(ab::OHW, bb)],
                );
            }
        }
        // AW: the len-masked emission word (a0 = rs2v bytes [0,n), zero
        // above) — the retired tape.byte/tape.zero mask selects, retargeted.
        for i in 0..8u32 {
            let hi = ohn(i);
            let mut nhi = vec![b.one];
            nhi.extend(hi.iter().copied());
            for bit in 0..8u32 {
                let col = 8 * i + bit;
                b.zeq(
                    "emit.aw",
                    "OHN_i·(rs2v_b ⊕ AW_b) = 0",
                    hi.clone(),
                    vec![c.rs2v as u32 + col, c.a(ab::AW, col)],
                );
                b.zeq(
                    "emit.awz",
                    "(1⊕OHN_i)·AW_b = 0",
                    nhi.clone(),
                    vec![c.a(ab::AW, col)],
                );
            }
        }
        // PW: the placed emission word at lanes (PW_b = AW_{b-a}) and OW:
        // the overflow view (OW_i = AW_{8-a+i}) — byte rotations pinned per
        // (a', i) pair by the OH8A one-hot.
        for ap in 0..8u32 {
            for i in 0..8u32 {
                if ap + i < 8 {
                    for bit in 0..8u32 {
                        b.zeq(
                            "emit.pw",
                            "OH8A[a']·(PW_{a'+i,b} ⊕ AW_{i,b}) = 0",
                            vec![c.a(ab::OH8A, ap)],
                            vec![
                                c.a(ab::PW, 8 * (ap + i) + bit),
                                c.a(ab::AW, 8 * i + bit),
                            ],
                        );
                    }
                }
                if ap >= 1 && i < ap {
                    for bit in 0..8u32 {
                        b.zeq(
                            "emit.ow",
                            "OH8A[a']·(OW_{i,b} ⊕ AW_{8-a'+i,b}) = 0",
                            vec![c.a(ab::OH8A, ap)],
                            vec![
                                c.a(ab::OW, 8 * i + bit),
                                c.a(ab::AW, 8 * (8 - ap + i) + bit),
                            ],
                        );
                    }
                }
            }
            if ap == 0 {
                for bit in 0..64u32 {
                    b.zeq(
                        "emit.ow0",
                        "OH8A[0]·OW_b = 0 (a=0: no overflow)",
                        vec![c.a(ab::OH8A, 0)],
                        vec![c.a(ab::OW, bit)],
                    );
                }
            }
        }
        // CO: the crossing bit [a+n > 8], bound per a' by the length
        // compare [n ≥ 9−a'] = Σ_{k=9−a'..8} TAPEOH[k−1], and zero off emit.
        for ap in 0..8u32 {
            let mut form = vec![c.a(ab::CO, 0)];
            if ap >= 1 {
                for slot in (8 - ap)..8u32 {
                    form.push(c.a(ab::TAPEOH, slot));
                }
            }
            b.zeq(
                "emit.co",
                "OH8A[a']·(CO ⊕ [n ≥ 9-a']) = 0",
                vec![c.a(ab::OH8A, ap)],
                form,
            );
        }
        b.zeq(
            "emit.co0",
            "(1⊕emit3)·CO = 0",
            vec![b.one, emit3],
            vec![c.a(ab::CO, 0)],
        );
        // the pending update: H' = CO ? OW : (emit3 ? 0 : H).
        for bit in 0..64u32 {
            b.zeq(
                "emit.holdx",
                "CO·(H'_b ⊕ OW_b) = 0 (crossing: flush-view becomes pending)",
                vec![c.a(ab::CO, 0)],
                vec![c.st_out_hold(bit), c.a(ab::OW, bit)],
            );
            b.zeq(
                "emit.hold0",
                "(emit3⊕CO)·H'_b = 0 (emit without crossing: pending clears)",
                vec![emit3, c.a(ab::CO, 0)],
                vec![c.st_out_hold(bit)],
            );
            b.zeq(
                "emit.holdc",
                "(1⊕emit3)·(H'_b ⊕ H_b) = 0 (non-emit: pending carries)",
                vec![b.one, emit3],
                vec![c.st_out_hold(bit), c.st_in_hold(bit)],
            );
        }
        // λ += n adder: NY_i = emit3·EC_A1_i (i<4), the maj carry chain,
        // and state_out.λ_i = λ_i ⊕ NY_i ⊕ LCARRY_i.
        for i in 0..4u32 {
            b.prod(
                "emit.ny",
                "NY_i = emit3·EC_A1_i",
                vec![emit3],
                vec![c.a(ab::EC_A1, i)],
                c.a(ab::NY, i),
            );
        }
        b.lin(
            "emit.lc0",
            "LCARRY[0] = 0",
            vec![c.a(ab::LCARRY, 0)],
            vec![],
        );
        for i in 0..4u32 {
            b.prod(
                "emit.lca",
                "LCA_i = (λ_i ⊕ NY_i)·LCARRY_i",
                vec![c.st_in_lam(i), c.a(ab::NY, i)],
                vec![c.a(ab::LCARRY, i)],
                c.a(ab::LCA, i),
            );
            b.prod(
                "emit.lcb",
                "LCB_i = λ_i·NY_i",
                vec![c.st_in_lam(i)],
                vec![c.a(ab::NY, i)],
                c.a(ab::LCB, i),
            );
            b.lin(
                "emit.lc",
                "LCARRY[i+1] = LCA_i ⊕ LCB_i",
                vec![c.a(ab::LCARRY, i + 1), c.a(ab::LCA, i), c.a(ab::LCB, i)],
                vec![],
            );
        }
        for i in 4..20u32 {
            b.prod(
                "emit.lc",
                "LCARRY[i+1] = λ_i·LCARRY_i (NY=0 above bit 3)",
                vec![c.st_in_lam(i)],
                vec![c.a(ab::LCARRY, i)],
                c.a(ab::LCARRY, i + 1),
            );
        }
        for i in 0..20u32 {
            let mut form = vec![c.st_out_lam(i), c.st_in_lam(i), c.a(ab::LCARRY, i)];
            if i < 4 {
                form.push(c.a(ab::NY, i));
            }
            b.lin(
                "emit.lam",
                "state_out.λ_i = λ_i ⊕ NY_i ⊕ LCARRY_i",
                form,
                vec![],
            );
        }
        // the src mix: src_b = old_b ⊕ H_b below a; PW_b on the window;
        // old_b above. selA_b = [b < a] = Σ_{a'>b} OH8A[a'].
        for lane in 0..8u32 {
            let mut sela: Vec<u32> = Vec::new();
            for ap in (lane + 1)..8u32 {
                sela.push(c.a(ab::OH8A, ap));
            }
            // [repr stage 2] the above-window mask: (emit3 ⊕ selA ⊕ OHW) —
            // the complement of the selectors on emit rows, and identically
            // zero off emit (both one-hots are emit-gated), so the
            // preserve row never touches guest stores.
            let mut nwin = vec![emit3];
            nwin.extend(sela.iter().copied());
            nwin.push(c.a(ab::OHW, lane));
            for bit in 0..8u32 {
                let col = 8 * lane + bit;
                b.zeq(
                    "emit.srca",
                    "selA_b·(src_b ⊕ old_b ⊕ H_b) = 0 (flush pending / preserve)",
                    sela.clone(),
                    vec![
                        c.store_src(col),
                        c.store_old(col),
                        c.st_in_hold(col),
                    ],
                );
                b.zeq(
                    "emit.srcw",
                    "OHW_b·(src_b ⊕ PW_b) = 0 (place the emission)",
                    vec![c.a(ab::OHW, lane)],
                    vec![c.store_src(col), c.a(ab::PW, col)],
                );
                b.zeq(
                    "emit.srco",
                    "(emit3⊕selA_b⊕OHW_b)·(src_b ⊕ old_b) = 0 (preserve above; zero off emit)",
                    nwin.clone(),
                    vec![c.store_src(col), c.store_old(col)],
                );
            }
        }
        // X's old half = the RAM read (the s2 store.old row is
        // class[STORE]-gated; the emit arm needs its own).
        for bit in 0..64u32 {
            b.zeq(
                "emit.old",
                "emit3·(store_copy.old_b ⊕ ram_r_b) = 0",
                vec![emit3],
                vec![c.store_old(bit), c.ram_r as u32 + bit],
            );
        }
        // the write address (an aligned BYTE address, 30 bits): wa =
        // 2^29 + k·8 with k = λ>>3 — bit 29 set, bits 20..28 zero, bits
        // 3..19 = λ bits 3..19, bits 0..2 zero (store.wa0 covers those on
        // every row). A concatenation, no carry.
        for i in 3..20u32 {
            b.zeq(
                "emit.wa",
                "emit3·(ram_wa_i ⊕ λ_i) = 0",
                vec![emit3],
                vec![c.ram_wa as u32 + i, c.st_in_lam(i)],
            );
        }
        for i in 20..29u32 {
            b.zeq(
                "emit.wa0",
                "emit3·ram_wa_i = 0",
                vec![emit3],
                vec![c.ram_wa as u32 + i],
            );
        }
        b.zeq(
            "emit.wa1",
            "emit3·(ram_wa_29 ⊕ 1) = 0",
            vec![emit3],
            vec![b.one, c.ram_wa as u32 + 29],
        );
    }

    // ---------- binds ----------
    b.lin(
        "bind.valid",
        "flags.VALID = ROM retire",
        vec![c.fl(flags_bits::VALID), c.fretire()],
        vec![],
    );
    b.lin(
        "bind.store_en",
        "flags.STORE_EN = class[STORE] ⊕ emit3 ([repr stage 2] the emit store)",
        vec![
            c.fl(flags_bits::STORE_EN),
            c.fclass(class::STORE),
            c.fl(flags_bits::ECALL_OH + ecall_kind::WRITE_OUTPUT),
        ],
        vec![],
    );
    // D4 WEFF: every value-producing row writes SOME cell (rd=x0 → tmp=32),
    // so WEFF = the writing classes ⊕ ecall kinds 1/2.
    // [witness-diet DIET#1b] WEFFP product temps are GONE; with W := WEFF ⊕
    // Σwriting-classes (a linear form), select-equality binds W on each arm
    // of the disjoint selector {EOH[GET_LEN], EOH[READ_INPUT]} (both are
    // class[ECALL]-gated eq7 decodes of distinct constants — forced disjoint
    // by their defining rows): kind-1/2 → W = 1; else → W = 0.
    let writing_classes: [u32; 9] = [
        class::ALU,
        class::OPW,
        class::LUI,
        class::AUIPC,
        class::LOAD,
        class::SHIFTI,
        class::RSEL,
        class::JAL,
        class::JALR,
    ];
    {
        let mut wform = vec![c.fl(flags_bits::WEFF)];
        wform.extend(writing_classes.iter().map(|&cls| c.fclass(cls)));
        let e1 = c.fl(flags_bits::ECALL_OH + ecall_kind::GET_LEN);
        let e2 = c.fl(flags_bits::ECALL_OH + ecall_kind::READ_INPUT);
        let mut w_one = wform.clone();
        w_one.push(one);
        b.zeq(
            "weff.k1",
            "EOH[GET_LEN]·(W ⊕ 1) = 0 (W = WEFF ⊕ Σwriting-classes)",
            vec![e1],
            w_one.clone(),
        );
        b.zeq(
            "weff.k2",
            "EOH[READ_INPUT]·(W ⊕ 1) = 0",
            vec![e2],
            w_one.clone(),
        );
        b.zeq(
            "weff.zero",
            "(1⊕EOH[GET_LEN]⊕EOH[READ_INPUT])·W = 0",
            vec![one, e1, e2],
            wform,
        );
    }
    let emit3b = c.fl(flags_bits::ECALL_OH + ecall_kind::WRITE_OUTPUT);
    for i in 0..3u32 {
        // [repr stage 2] the emit store's window starts at lane 0, so the
        // addr bits are SUM's on guest stores and 0 on emit rows.
        b.zeq(
            "bind.lowaddr",
            "(1⊕emit3)·(lowbits.addr_i ⊕ SUM_i) = 0",
            vec![b.one, emit3b],
            vec![c.low_addr(i), c.a(ab::SUM, i)],
        );
        b.zeq(
            "bind.lowaddr0",
            "emit3·lowbits.addr_i = 0",
            vec![emit3b],
            vec![c.low_addr(i)],
        );
    }
    for i in 0..2u32 {
        // the width field's low bits: ROM decode on guest stores; the emit
        // rows' third bit and full value are pinned by the ROUTER's
        // increment identity (over-wide windows give zero increments above
        // because src = old there — emit.srco), so no s1 count rows.
        b.zeq(
            "bind.widthmode",
            "(1⊕emit3)·(lowbits.w_i ⊕ ROM width_i) = 0",
            vec![b.one, emit3b],
            vec![c.width_mode(i), c.fwidth(i)],
        );
    }

    // ---------- v2.1 state tape (replaces Remark-4 next rows) ----------
    // The circuit references ONLY its own row: state_out = transition(row),
    // state_in binds to the row's own pc/halted/retired segments, and
    // inc.state = state_in XOR state_out. The CHAIN in[j+1] = out[j] is the
    // memory lead's BinaryTwist-state instance (prefix-XOR over inc.state);
    // the R1CS never spans instances.
    for i in 0..a_rom {
        // [witness-diet DIET#1b] the state_out.pc bind moved to s2
        // pc.wdel/pc.wdel0: N = state_out.pc ⊕ JSEQ ⊕ INC ⊕ JPC ⊕ JPCA is
        // bound there by the TAKB select-equality pair (N = npc_t⊕npc_nt on
        // taken branch rows, 0 otherwise) — the same identity the two rows
        // here enforced through the WDEL product temp.
        b.lin(
            "state.bind_pc",
            "state_in.pc_i = pc_i",
            vec![c.st_in_pc(i), c.pc as u32 + i],
            vec![],
        );
    }
    b.lin(
        "state.out_halted",
        "state_out.halted = halted ⊕ HLATCH",
        vec![
            c.fl(flags_bits::HALTED),
            c.a(ab::HLATCH, 0),
            c.st_out_halted(),
        ],
        vec![],
    );
    b.lin(
        "state.bind_halted",
        "state_in.halted = flags.halted",
        vec![c.st_in_halted(), c.fl(flags_bits::HALTED)],
        vec![],
    );
    for i in 0..32u32 {
        let cin_i = if i == 0 {
            c.fretire()
        } else {
            c.a(ab::RCARRY, i - 1)
        };
        b.lin(
            "state.out_retired",
            "state_out.retired_i = retired_i ⊕ c_i",
            vec![c.fl_retired(i), cin_i, c.st_out_retired(i)],
            vec![],
        );
        b.lin(
            "state.bind_retired",
            "state_in.retired_i = flags.retired_i",
            vec![c.st_in_retired(i), c.fl_retired(i)],
            vec![],
        );
    }
    let st_in_bit = |k: u32| {
        if k < a_rom {
            c.st_in_pc(k)
        } else if k == a_rom {
            c.st_in_halted()
        } else if k < a_rom + 33 {
            c.st_in_retired(k - a_rom - 1)
        } else if k < a_rom + 53 {
            c.st_in_lam(k - a_rom - 33)
        } else {
            c.st_in_hold(k - a_rom - 53)
        }
    };
    let st_out_bit = |k: u32| {
        if k < a_rom {
            c.st_out_pc(k)
        } else if k == a_rom {
            c.st_out_halted()
        } else if k < a_rom + 33 {
            c.st_out_retired(k - a_rom - 1)
        } else if k < a_rom + 53 {
            c.st_out_lam(k - a_rom - 33)
        } else {
            c.st_out_hold(k - a_rom - 53)
        }
    };
    for k in 0..(a_rom + 117) {
        b.lin(
            "state.inc",
            "inc.state_k = state_in_k ⊕ state_out_k",
            vec![st_in_bit(k), st_out_bit(k), c.st_inc(k)],
            vec![],
        );
    }

    S1 {
        mats: SparseR1cs {
            rows: b.rows,
            next_rows: b.next,
        },
        reg,
        one_col: zc.one,
    }
}

/// eq0-tree over 5 leaves (1⊕b_i): node k = AND of leaves 0..=k+1.
fn eq0_tree(b: &mut B1, name: &'static str, ident: &'static str, bits: &[u32; 5], base: u32) {
    let one = b.one;
    let leaf = |i: u32| vec![one, bits[i as usize]];
    let l0 = leaf(0);
    let l1 = leaf(1);
    b.prod(name, ident, l0, l1, base);
    for k in 1..4u32 {
        b.prod(name, ident, vec![base + k - 1], leaf(k + 1), base + k);
    }
}
