// RV64C -> RV64I expansion (full RV64C table) and a strict base-RV64I
// validator. Everything else (M/A/F/D/C, privileged, CSR) is rejected loudly.

// ---------------------------------------------------------------------------
// Encoders (RV64I)
// ---------------------------------------------------------------------------

pub fn enc_r(opcode: u32, rd: u32, f3: u32, rs1: u32, rs2: u32, f7: u32) -> u32 {
    opcode | (rd << 7) | (f3 << 12) | (rs1 << 15) | (rs2 << 20) | (f7 << 25)
}

pub fn enc_i(opcode: u32, rd: u32, f3: u32, rs1: u32, imm: i32) -> u32 {
    opcode | (rd << 7) | (f3 << 12) | (rs1 << 15) | ((imm as u32 & 0xfff) << 20)
}

pub fn enc_s(opcode: u32, f3: u32, rs1: u32, rs2: u32, imm: i32) -> u32 {
    let i = imm as u32;
    opcode
        | ((i >> 5) & 0x7f) << 25
        | (rs2 << 20)
        | (rs1 << 15)
        | (f3 << 12)
        | (i & 0x1f) << 7
}

pub fn enc_b(opcode: u32, f3: u32, rs1: u32, rs2: u32, imm: i32) -> u32 {
    let i = imm as u32;
    opcode
        | ((i >> 12) & 1) << 31
        | ((i >> 5) & 0x3f) << 25
        | (rs2 << 20)
        | (rs1 << 15)
        | (f3 << 12)
        | ((i >> 1) & 0xf) << 8
        | ((i >> 11) & 1) << 7
}

pub fn enc_u(opcode: u32, rd: u32, imm20: i32) -> u32 {
    opcode | (rd << 7) | (imm20 as u32 & 0xfffff) << 12
}

/// U-type immediate (LUI/AUIPC): the 20-bit field at bits 31:12, holding
/// the target value's bits 31:12 (sign-extended to 32 bits by hardware).
pub fn imm_u20(w: u32) -> i32 {
    let field = (w >> 12) & 0xfffff;
    (field << 12) as i32
}

pub fn enc_j(opcode: u32, rd: u32, imm: i32) -> u32 {
    let i = imm as u32;
    opcode
        | (rd << 7)
        | ((i >> 20) & 1) << 31
        | ((i >> 1) & 0x3ff) << 21
        | ((i >> 11) & 1) << 20
        | ((i >> 12) & 0xff) << 12
}

// ---------------------------------------------------------------------------
// Decoders (for relocation + verification)
// ---------------------------------------------------------------------------

pub fn opcode(w: u32) -> u32 {
    w & 0x7f
}
pub fn rd(w: u32) -> u32 {
    (w >> 7) & 0x1f
}
pub fn funct3(w: u32) -> u32 {
    (w >> 12) & 7
}
pub fn rs1(w: u32) -> u32 {
    (w >> 15) & 0x1f
}
pub fn rs2(w: u32) -> u32 {
    (w >> 20) & 0x1f
}
pub fn funct7(w: u32) -> u32 {
    (w >> 25) & 0x7f
}

/// I-type immediate (sign-extended 12 bits).
pub fn imm_i(w: u32) -> i32 {
    ((w as i32) >> 20) as i32
}

/// B-type immediate (sign-extended 13 bits, low bit 0).
pub fn imm_b(w: u32) -> i32 {
    let i = (((w >> 31) & 1) << 12)
        | (((w >> 7) & 1) << 11)
        | (((w >> 25) & 0x3f) << 5)
        | (((w >> 8) & 0xf) << 1);
    sign_extend(i, 13)
}

/// J-type immediate (sign-extended 21 bits, low bit 0).
pub fn imm_j(w: u32) -> i32 {
    let i = (((w >> 31) & 1) << 20)
        | (((w >> 12) & 0xff) << 12)
        | (((w >> 20) & 1) << 11)
        | (((w >> 21) & 0x3ff) << 1);
    sign_extend(i, 21)
}

fn sign_extend(v: u32, bits: u32) -> i32 {
    let shift = 32 - bits;
    ((v << shift) as i32) >> shift
}

fn sext6(v: u32) -> i32 {
    sign_extend(v, 6)
}

// ---------------------------------------------------------------------------
// Strict base-RV64I validator for 32-bit instructions.
// ---------------------------------------------------------------------------

pub const OP_LUI: u32 = 0x37;
pub const OP_AUIPC: u32 = 0x17;
pub const OP_JAL: u32 = 0x6f;
pub const OP_JALR: u32 = 0x67;
pub const OP_BRANCH: u32 = 0x63;
pub const OP_LOAD: u32 = 0x03;
pub const OP_STORE: u32 = 0x23;
pub const OP_IMM: u32 = 0x13;
pub const OP: u32 = 0x33;
pub const OP32: u32 = 0x3b;
pub const OP_IMM32: u32 = 0x1b;
pub const OP_FENCE: u32 = 0x0f;
pub const OP_SYSTEM: u32 = 0x73;

/// Validate that a 32-bit word is an uncompressed base RV64I instruction.
/// Returns Err with a loud description for anything else (M/A/F/D/CSR/priv).
pub fn validate_rv64i(w: u32) -> Result<(), String> {
    let op = opcode(w);
    let f3 = funct3(w);
    let f7 = funct7(w);
    match op {
        OP_LUI | OP_AUIPC | OP_JAL => Ok(()),
        OP_JALR => {
            if f3 != 0 {
                Err(format!("JALR funct3={f3} (not base RV64I)"))
            } else {
                Ok(())
            }
        }
        OP_BRANCH => match f3 {
            0 | 1 | 4 | 5 | 6 | 7 => Ok(()),
            _ => Err(format!("branch funct3={f3} is illegal")),
        },
        OP_LOAD => match f3 {
            0 | 1 | 2 | 3 | 4 | 5 | 6 => Ok(()), // LB LH LW LD LBU LHU LWU
            7 => Err("load funct3=7 is illegal".into()),
            _ => unreachable!(),
        },
        OP_STORE => match f3 {
            0 | 1 | 2 | 3 => Ok(()), // SB SH SW SD
            _ => Err(format!("store funct3={f3} is illegal (F-store?)")),
        },
        OP_IMM => {
            if f3 == 1 {
                // SLLI: funct6 (bits 31:26) must be 0, or the Zba SLLI_UW
                // slot the superset doctrine accepts (decode.rs).
                match w >> 26 {
                    0 | 0b011010 => Ok(()),
                    _ => Err("SLLI with illegal funct6 (F extension?)".into()),
                }
            } else if f3 == 5 {
                // SRLI/SRAI: funct6 0, 0x10 (SRAI), 0x18 (Zbb RORI), or the
                // exact Zbb REV8 pattern (imm[11:0] = 0x6b8).
                let f6 = w >> 26;
                if f6 == 0 || f6 == 0x10 || f6 == 0x18 || (f6 == 0x1a && (w >> 20) & 0xfff == 0x6b8) {
                    Ok(())
                } else {
                    Err(format!("shift-right-imm funct6={f6:#x} is illegal"))
                }
            } else {
                Ok(())
            }
        }
        OP => {
            if f7 == 1 {
                let name = match f3 {
                    0 => "MUL",
                    1 => "MULH",
                    2 => "MULHSU",
                    3 => "MULHU",
                    4 => "DIV",
                    5 => "DIVU",
                    6 => "REM",
                    7 => "REMU",
                    _ => unreachable!(),
                };
                Err(format!("M-extension instruction {name} is forbidden"))
            } else {
                match (f7, f3) {
                    (0x00, _) => Ok(()),
                    (0x20, 0) | (0x20, 5) => Ok(()), // SUB / SRA
                    // Zbb complementing logic (decode.rs superset doctrine):
                    // XNOR / ORN / ANDN.
                    (0x20, 4) | (0x20, 6) | (0x20, 7) => Ok(()),
                    // Zbb register rotates: ROL / ROR (decode accepts; the
                    // micro-expansion rejects them loudly — base-RV64I
                    // hidden ELFs cannot contain the encodings).
                    (0x30, 1) | (0x30, 5) => Ok(()),
                    _ => Err(format!("OP funct7={f7:#x} funct3={f3} is illegal")),
                }
            }
        }
        OP_IMM32 => {
            // ADDIW, SLLIW, SRLIW, SRAIW (+ Zbb RORIW: f7 0x30 at f3=5).
            match f3 {
                0 => Ok(()),
                1 if f7 == 0 => Ok(()),
                5 if f7 == 0 || f7 == 0x20 || f7 == 0x30 => Ok(()),
                _ => Err(format!("OP-IMM-32 funct3={f3} funct7={f7:#x} is illegal")),
            }
        }
        OP32 => {
            if f7 == 1 {
                let name = match f3 {
                    0 => "MULW",
                    4 => "DIVW",
                    5 => "DIVUW",
                    6 => "REMW",
                    7 => "REMUW",
                    _ => "M32",
                };
                Err(format!("M-extension instruction {name} is forbidden"))
            } else {
                match (f7, f3) {
                    (0x00, _) => Ok(()),
                    (0x20, 0) | (0x20, 5) => Ok(()), // SUBW / SRAW
                    // Zbb W rotates ROLW / RORW (decode-only superset).
                    (0x30, 1) | (0x30, 5) => Ok(()),
                    _ => Err(format!("OP-32 funct7={f7:#x} funct3={f3} is illegal")),
                }
            }
        }
        OP_FENCE => {
            if f3 == 0 {
                Ok(()) // FENCE (FENCE.I would be f3=1: Zifencei, not base I)
            } else {
                Err(format!("MISC-MEM funct3={f3} (FENCE.I?) not allowed"))
            }
        }
        OP_SYSTEM => {
            if f3 == 0 {
                let imm12 = w >> 20;
                match imm12 {
                    0 => Ok(()),  // ECALL
                    1 => Ok(()),  // EBREAK (valid base I; faults if executed)
                    _ => Err("privileged ecall/ebreak-style instruction".into()),
                }
            } else {
                Err(format!("CSR instruction funct3={f3} is forbidden"))
            }
        }
        0x07 => Err("F/D load (FLW/FLD) is forbidden".into()),
        0x27 => Err("F/D store (FSW/FSD) is forbidden".into()),
        0x53 => Err("F/D arithmetic (OP-FP) is forbidden".into()),
        0x2f => Err("A-extension AMO instruction is forbidden".into()),
        _ => Err(format!("opcode {op:#04x} is not base RV64I")),
    }
}

// ---------------------------------------------------------------------------
// RV64C expansion: every legal RV64C 16-bit instruction expands to exactly one
// 32-bit base RV64I instruction.
// ---------------------------------------------------------------------------

/// Expand one RV64C halfword to its exact uncompressed RV64I encoding.
/// Reserved/illegal encodings and F/D encodings are rejected loudly.
pub fn expand_c(ch: u16) -> Result<u32, String> {
    let c = ch as u32;
    let q = c & 3;
    let f3 = (c >> 13) & 7;
    if q == 3 {
        return Err("quadrant 3 is reserved (32-bit instruction space)".into());
    }
    match (q, f3) {
        // ---------------- quadrant 0 ----------------
        (0, 0) => {
            // C.ADDI4SPN
            let imm = (((c >> 11) & 3) << 4)
                | (((c >> 7) & 0xf) << 6)
                | (((c >> 6) & 1) << 2)
                | (((c >> 5) & 1) << 3);
            if imm == 0 {
                return Err("C.ADDI4SPN with nzuimm=0 is reserved".into());
            }
            let rdp = ((c >> 2) & 7) + 8;
            Ok(enc_i(0x13, rdp, 0, 2, imm as i32)) // addi rd', x2, nzuimm
        }
        (0, 1) => Err("C.FLD (F/D extension) is forbidden".into()),
        (0, 2) => {
            // C.LW
            let imm = ((((c >> 10) & 7) << 3) | (((c >> 6) & 1) << 2) | (((c >> 5) & 1) << 6)) as i32;
            let rs1p = ((c >> 7) & 7) + 8;
            let rdp = ((c >> 2) & 7) + 8;
            Ok(enc_i(0x03, rdp, 2, rs1p, imm)) // lw
        }
        (0, 3) => {
            // C.LD
            let imm = ((((c >> 10) & 7) << 3) | (((c >> 5) & 3) << 6)) as i32;
            let rs1p = ((c >> 7) & 7) + 8;
            let rdp = ((c >> 2) & 7) + 8;
            Ok(enc_i(0x03, rdp, 3, rs1p, imm)) // ld
        }
        (0, 4) => Err("quadrant-0 funct3=100 is reserved".into()),
        (0, 5) => Err("C.FSD (F/D extension) is forbidden".into()),
        (0, 6) => {
            // C.SW
            let imm = ((((c >> 10) & 7) << 3) | (((c >> 6) & 1) << 2) | (((c >> 5) & 1) << 6)) as i32;
            let rs1p = ((c >> 7) & 7) + 8;
            let rs2p = ((c >> 2) & 7) + 8;
            Ok(enc_s(0x23, 2, rs1p, rs2p, imm)) // sw
        }
        (0, 7) => {
            // C.SD
            let imm = ((((c >> 10) & 7) << 3) | (((c >> 5) & 3) << 6)) as i32;
            let rs1p = ((c >> 7) & 7) + 8;
            let rs2p = ((c >> 2) & 7) + 8;
            Ok(enc_s(0x23, 3, rs1p, rs2p, imm)) // sd
        }

        // ---------------- quadrant 1 ----------------
        (1, 0) => {
            // C.ADDI / C.NOP
            let imm = sext6((((c >> 12) & 1) << 5 | (c >> 2) & 0x1f) as u32);
            let r = (c >> 7) & 31;
            Ok(enc_i(0x13, r, 0, r, imm))
        }
        (1, 1) => {
            // C.ADDIW
            let r = (c >> 7) & 31;
            if r == 0 {
                return Err("C.ADDIW with rd=x0 is reserved".into());
            }
            let imm = sext6((((c >> 12) & 1) << 5 | (c >> 2) & 0x1f) as u32);
            Ok(enc_i(0x1b, r, 0, r, imm))
        }
        (1, 2) => {
            // C.LI
            let imm = sext6((((c >> 12) & 1) << 5 | (c >> 2) & 0x1f) as u32);
            let r = (c >> 7) & 31;
            Ok(enc_i(0x13, r, 0, 0, imm))
        }
        (1, 3) => {
            let r = (c >> 7) & 31;
            if r == 2 {
                // C.ADDI16SP
                let imm = (((c >> 12) & 1) << 9)
                    | (((c >> 6) & 1) << 4)
                    | (((c >> 5) & 1) << 6)
                    | (((c >> 3) & 3) << 7)
                    | (((c >> 2) & 1) << 5);
                let imm = sign_extend(imm as u32, 10);
                if imm == 0 {
                    return Err("C.ADDI16SP with nzimm=0 is reserved".into());
                }
                Ok(enc_i(0x13, 2, 0, 2, imm))
            } else {
                // C.LUI
                let val = sign_extend(((((c >> 12) & 1) << 17 | ((c >> 2) & 0x1f) << 12) as u32), 18);
                if val == 0 {
                    return Err("C.LUI with nzimm=0 is reserved".into());
                }
                Ok(enc_u(0x37, r, val >> 12))
            }
        }
        (1, 4) => {
            let rd = ((c >> 7) & 7) + 8;
            match (c >> 10) & 3 {
                0 => {
                    // C.SRLI
                    let sh = ((((c >> 12) & 1) << 5) | ((c >> 2) & 0x1f)) as i32;
                    if sh == 0 {
                        return Err("C.SRLI with shamt=0 (c.srli64) rejected".into());
                    }
                    Ok(enc_i(0x13, rd, 5, rd, sh))
                }
                1 => {
                    // C.SRAI
                    let sh = ((((c >> 12) & 1) << 5) | ((c >> 2) & 0x1f)) as i32;
                    if sh == 0 {
                        return Err("C.SRAI with shamt=0 (c.srai64) rejected".into());
                    }
                    Ok(enc_i(0x13, rd, 5, rd, sh | 0x400))
                }
                2 => {
                    // C.ANDI
                    let imm = sext6((((c >> 12) & 1) << 5 | (c >> 2) & 0x1f) as u32);
                    Ok(enc_i(0x13, rd, 7, rd, imm))
                }
                _ => {
                    let rs2 = ((c >> 2) & 7) + 8;
                    if ((c >> 12) & 1) == 0 {
                        match (c >> 5) & 3 {
                            0 => Ok(enc_r(0x33, rd, 0, rd, rs2, 0x20)), // C.SUB
                            1 => Ok(enc_r(0x33, rd, 4, rd, rs2, 0)),     // C.XOR
                            2 => Ok(enc_r(0x33, rd, 6, rd, rs2, 0)),     // C.OR
                            3 => Ok(enc_r(0x33, rd, 7, rd, rs2, 0)),     // C.AND
                            _ => unreachable!(),
                        }
                    } else {
                        match (c >> 5) & 3 {
                            0 => Ok(enc_r(0x3b, rd, 0, rd, rs2, 0x20)), // C.SUBW
                            1 => Ok(enc_r(0x3b, rd, 0, rd, rs2, 0)),     // C.ADDW
                            _ => Err("quadrant-1 shift-adjacent reserved (RV64)".into()),
                        }
                    }
                }
            }
        }
        (1, 5) => {
            // C.J -> jal x0
            let imm = (((c >> 12) & 1) << 11)
                | (((c >> 11) & 1) << 4)
                | (((c >> 9) & 3) << 8)
                | (((c >> 8) & 1) << 10)
                | (((c >> 7) & 1) << 6)
                | (((c >> 6) & 1) << 7)
                | (((c >> 3) & 7) << 1)
                | (((c >> 2) & 1) << 5);
            let imm = sign_extend(imm as u32, 12);
            Ok(enc_j(0x6f, 0, imm))
        }
        (1, 6) => {
            // C.BEQZ
            let imm = (((c >> 12) & 1) << 8)
                | (((c >> 10) & 3) << 3)
                | (((c >> 5) & 3) << 6)
                | (((c >> 3) & 3) << 1)
                | (((c >> 2) & 1) << 5);
            let imm = sign_extend(imm as u32, 9);
            let rs1p = ((c >> 7) & 7) + 8;
            Ok(enc_b(0x63, 0, rs1p, 0, imm))
        }
        (1, 7) => {
            // C.BNEZ
            let imm = (((c >> 12) & 1) << 8)
                | (((c >> 10) & 3) << 3)
                | (((c >> 5) & 3) << 6)
                | (((c >> 3) & 3) << 1)
                | (((c >> 2) & 1) << 5);
            let imm = sign_extend(imm as u32, 9);
            let rs1p = ((c >> 7) & 7) + 8;
            Ok(enc_b(0x63, 1, rs1p, 0, imm))
        }

        // ---------------- quadrant 2 ----------------
        (2, 0) => {
            // C.SLLI
            let r = (c >> 7) & 31;
            let sh = ((((c >> 12) & 1) << 5) | ((c >> 2) & 0x1f)) as i32;
            if sh == 0 {
                return Err("C.SLLI with shamt=0 (c.slli64) rejected".into());
            }
            Ok(enc_i(0x13, r, 1, r, sh))
        }
        (2, 1) => Err("C.FLDSP (F/D extension) is forbidden".into()),
        (2, 2) => {
            // C.LWSP
            let r = (c >> 7) & 31;
            if r == 0 {
                return Err("C.LWSP with rd=x0 is reserved".into());
            }
            let imm = ((((c >> 12) & 1) << 5) | (((c >> 4) & 7) << 2) | (((c >> 2) & 3) << 6)) as i32;
            Ok(enc_i(0x03, r, 2, 2, imm))
        }
        (2, 3) => {
            // C.LDSP
            let r = (c >> 7) & 31;
            if r == 0 {
                return Err("C.LDSP with rd=x0 is reserved".into());
            }
            let imm = ((((c >> 12) & 1) << 5) | (((c >> 5) & 3) << 3) | (((c >> 2) & 7) << 6)) as i32;
            Ok(enc_i(0x03, r, 3, 2, imm))
        }
        (2, 4) => {
            let rs1 = (c >> 7) & 31;
            let rs2 = (c >> 2) & 31;
            if ((c >> 12) & 1) == 0 {
                if rs2 == 0 {
                    // C.JR
                    if rs1 == 0 {
                        return Err("C.JR with rs1=x0 is reserved".into());
                    }
                    Ok(enc_i(0x67, 0, 0, rs1, 0))
                } else {
                    // C.MV
                    Ok(enc_r(0x33, rs1, 0, 0, rs2, 0))
                }
            } else if rs2 == 0 {
                if rs1 == 0 {
                    // C.EBREAK
                    Ok(0x0010_0073)
                } else {
                    // C.JALR
                    Ok(enc_i(0x67, 1, 0, rs1, 0))
                }
            } else {
                // C.ADD
                Ok(enc_r(0x33, rs1, 0, rs1, rs2, 0))
            }
        }
        (2, 5) => Err("C.FSDSP (F/D extension) is forbidden".into()),
        (2, 6) => {
            // C.SWSP
            let imm = ((((c >> 9) & 0xf) << 2) | (((c >> 7) & 3) << 6)) as i32;
            let rs2 = (c >> 2) & 31;
            Ok(enc_s(0x23, 2, 2, rs2, imm))
        }
        (2, 7) => {
            // C.SDSP
            let imm = ((((c >> 10) & 7) << 3) | (((c >> 7) & 7) << 6)) as i32;
            let rs2 = (c >> 2) & 31;
            Ok(enc_s(0x23, 3, 2, rs2, imm))
        }
        _ => unreachable!(),
    }
}
