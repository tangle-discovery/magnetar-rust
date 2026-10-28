//! Trace builder: `Vec<StepRecord>` (+ input) → the W bit-matrix (one row
//! per virtual cycle, layout per `layout.rs`) + auxiliary vectors.
//!
//! Every alu temporary is derived here EXACTLY as the s1/s2 identities
//! demand (the gate cross-checks them). Deterministic: same records + input
//! ⇒ identical bits.
//!
//! Tree conventions shared with s1/s2: for an AND-tree over leaves l_0..l_{n-1},
//! node k (k = 0..n-2) = AND of leaves 0..=k+1 (so node 0 = l_0·l_1); the
//! root is node n-2. For an eq-tree over bits v vs constant c, leaf_i =
//! 1 ⊕ v_i ⊕ c_i. For a decode of an n-bit field, OH[k] = eq(val, k) and the
//! internals live in OH_TREE[k·(n-1) .. +n-1).
//!
//! ECALL ports (Q-rom-1): StepRecord.rs1v/rs2v are 0 on ECALL cycles (the
//! ROM row has rs1=rs2=0). The builder maintains a shadow register file from
//! the records' write log and writes the ARCHITECTURAL a7/a0 into the row's
//! rs1v/rs2v segments on ECALL rows, and a1 into the alu EC_A1 word. When
//! vm-rom lands rs1=17/rs2=10 + rs3v, only `ecall_ports` changes.

use crate::cols::Cols;
use crate::layout::{flags_bits, Layout};
use crate::visa::{alu_bits, class, jsubc, op};
use mvm::micro::StepRecord;

/// Auxiliary witness vectors (produced for the memory arguments; not read by
/// R1CS). Flattened row-major, T rows × width bits.
#[derive(Clone, Debug, Default)]
pub struct AuxVectors {
    pub oh_rs1: Vec<u8>,
    pub oh_rs2: Vec<u8>,
    pub oh_rd: Vec<u8>,
    pub oh_ramr: Vec<u8>,
    pub oh_ramw: Vec<u8>,
    pub inc_regs: Vec<u8>,
    pub inc_ram: Vec<u8>,
}

impl AuxVectors {
    fn new(t: usize) -> AuxVectors {
        AuxVectors {
            oh_rs1: vec![0; t * 6],
            oh_rs2: vec![0; t * 6],
            oh_rd: vec![0; t * 6],
            oh_ramr: vec![0; t * 30],
            oh_ramw: vec![0; t * 30],
            inc_regs: vec![0; t * 64],
            inc_ram: vec![0; t * 64],
        }
    }
}

/// Bit-packed W bit-matrix: `rows` cycles x `w_vars` bits, LSB-first within
/// each u128 word, `row_words` words per row — the SAME layout as
/// mspartan's `WitnessBits` (and the packed G table's pack_bits), so the
/// words move into the prover with zero repacking.
/// [scale-memory DIET#6] the byte-per-bit trace (rows x total_cols BYTES —
/// 4 GiB at fib 2^19, 16 GiB at 2^21, held as t separate ~8 KiB row Vecs
/// that the arena never returns) is GONE: build_trace packs each row into
/// this one flat buffer at emission (1/8 the bytes, a single allocation).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackedBits {
    words: Vec<u128>,
    row_words: usize,
    rows: usize,
    w_vars: usize,
}

impl PackedBits {
    pub fn new(rows: usize, w_vars: usize) -> Self {
        let row_words = w_vars.div_ceil(128);
        Self {
            words: vec![0u128; rows * row_words],
            row_words,
            rows,
            w_vars,
        }
    }

    pub fn rows(&self) -> usize {
        self.rows
    }

    pub fn w_vars(&self) -> usize {
        self.w_vars
    }

    /// Bit (u, j) as 0/1 — the packed reading of the old `w_bits[u][j]`.
    pub fn bit(&self, u: usize, j: usize) -> u8 {
        debug_assert!(u < self.rows && j < self.w_vars);
        ((self.words[u * self.row_words + j / 128] >> (j % 128)) & 1) as u8
    }

    /// Flip bit (u, j) (tamper tests).
    pub fn xor_bit(&mut self, u: usize, j: usize) {
        debug_assert!(u < self.rows && j < self.w_vars);
        self.words[u * self.row_words + j / 128] ^= 1u128 << (j % 128);
    }

    /// Pack one byte-per-bit row (the emitter's scratch row) into row u.
    /// Identical bits to `WitnessBits::from_bits` over the byte rows: bit j
    /// set iff row[j] & 1.
    pub fn pack_row(&mut self, u: usize, row: &[u8]) {
        debug_assert_eq!(row.len(), self.w_vars);
        let base = u * self.row_words;
        for (j, &b) in row.iter().enumerate() {
            if b & 1 == 1 {
                self.words[base + j / 128] |= 1u128 << (j % 128);
            }
        }
    }

    /// Unpack row u to byte-per-bit form (tests / debug consumers).
    pub fn to_row_bytes(&self, u: usize) -> Vec<u8> {
        debug_assert!(u < self.rows);
        (0..self.w_vars).map(|j| self.bit(u, j)).collect()
    }

    /// Move the packed words out (zero-copy handoff to the prover's
    /// WitnessBits::from_packed).
    pub fn into_parts(self) -> (Vec<u128>, usize, usize, usize) {
        (self.words, self.row_words, self.rows, self.w_vars)
    }
}

pub struct Trace {
    /// row per virtual cycle: the W bit-matrix, bit-packed at emission
    /// ([scale-memory DIET#6]; `to_row_bytes(u)` reproduces the old byte row).
    pub w_bits: PackedBits,
    pub aux: AuxVectors,
    pub layout: Layout,
}

fn sext32(v: u64) -> u64 {
    ((v as u32) as i32) as i64 as u64
}

/// LE word from the public input at byte offset `off` (kind 2 semantics:
/// n = min(8, 32−off); off ≥ 32 ⇒ 0).
pub fn input_word(input32: &[u8; 32], off: u64) -> u64 {
    if off >= 32 {
        return 0;
    }
    let off = off as usize;
    let n = (32 - off).min(8);
    let mut v = 0u64;
    for i in 0..n {
        v |= (input32[off + i] as u64) << (8 * i);
    }
    v
}

/// In-circuit load extraction: word `ram`, byte offset `low` (0..8), ldk kind.
pub fn load_ext(ram: u64, low: u32, ldk: u32) -> u64 {
    let (width, signed) = match ldk {
        0 => (1u32, true),
        1 => (2, true),
        2 => (4, true),
        3 => (8, true),
        4 => (1, false),
        5 => (2, false),
        6 => (4, false),
        _ => (8, true),
    };
    let mut v = 0u64;
    for i in 0..width {
        let pos = (low + i) & 7;
        v |= ((ram >> (8 * pos)) & 0xff) << (8 * i);
    }
    if signed && width < 8 {
        let sh = 64 - 8 * width as u64;
        (((v << sh) as i64) >> sh) as u64
    } else {
        v
    }
}

/// Recover the RSEL step index j from the routing one-hot pair (amount=2^j,
/// D2rev encoding: hlo lane = kind*4+(amount>>4), hhi lane = amount&15).
fn rsel_j(hlo: u16, hhi: u16) -> u32 {
    // hhi lane = amount & 15 (D2rev encoding). Step j<4: amount 2^j -> lane
    // 2^j (pattern bit 2^j). Steps j>=4: amount 16/32 -> lane 0 (pattern bit
    // 0) with the high amount bit in the hlo position.
    if hhi & !1 != 0 {
        let lane = hhi.trailing_zeros(); // lane = amount & 15 = 2^j for j<4
        lane.trailing_zeros() // j = log2(amount)
    } else {
        let pos = hlo.trailing_zeros() as u32;
        4 + (pos % 4).trailing_zeros()
    }
}

/// prefix-AND eq-tree over the complement of a 6-bit value: node k = AND of
/// leaves (1⊕b_i), i=0..k+1 — root (bit 4) = eq6(v, 0).
fn eq0_tree6(v: u64) -> Vec<u8> {
    let leaves: Vec<u8> = (0..6).map(|i| (1 ^ ((v >> i) & 1)) as u8).collect();
    and_tree(&leaves)
}

/// eq-decode of an n-bit field value: returns (internals, roots). Internals
/// per k: n-1 prefix-AND nodes (node j = AND of leaves 0..=j+1), root last.
fn decode_tree(val: u64, n: u32) -> (Vec<u8>, Vec<u8>) {
    let count = 1usize << n;
    let mut internals = vec![0u8; count * (n as usize - 1)];
    let mut roots = vec![0u8; count];
    for k in 0..count {
        let mut acc = 1u8;
        for j in 0..n {
            let leaf = (1 ^ ((val >> j) & 1) ^ (((k as u64) >> j) & 1)) as u8;
            acc &= leaf;
            if j >= 1 {
                internals[k * (n as usize - 1) + (j as usize - 1)] = acc;
            }
        }
        roots[k] = acc;
    }
    (internals, roots)
}

/// prefix-AND tree over explicit leaf bits: node k = AND of leaves 0..=k+1.
fn and_tree(leaves: &[u8]) -> Vec<u8> {
    let mut nodes = vec![0u8; leaves.len().saturating_sub(1)];
    let mut acc = leaves.first().copied().unwrap_or(1);
    for k in 0..nodes.len() {
        acc &= leaves[k + 1];
        nodes[k] = acc;
    }
    nodes
}

/// Build the trace. `records` is the micro-executor output INCLUDING halted
/// padding rows.
pub fn build_trace(records: &[StepRecord], input32: &[u8; 32], layout: Layout) -> Trace {
    let cols = Cols::new(layout.clone());
    let a = layout.a_rom;
    let total = layout.total_cols() as usize;
    let t = records.len();
    assert!(a >= 1);

    let mut w = PackedBits::new(t, total);
    // [scale-memory DIET#6] the per-cycle scratch row (reused, zeroed each
    // cycle; packed into `w` at the row's end).
    let mut r = vec![0u8; total];
    // v2.1 state tape: state_out(j) = state(j+1); the final row self-loops
    // (it is either the halting ECALL's HALT-row successor or halted padding).
    // state_out(j) = the state ENTERED after row j:
    //   pc = next row's micro-pc (self on the final padding row),
    //   halted = next row's halted flag (self on the final row),
    //   retired = THIS row's post-cycle count (== next row's pre count).
    let state_out_word: Vec<u64> = records
        .iter()
        .enumerate()
        .map(|(j, rec)| {
            let (pc_o, hal_o) = match records.get(j + 1) {
                Some(next) => (next.micro_pc as u64, next.halted as u64),
                None => (rec.micro_pc as u64, 1u64),
            };
            // [repr stage 2] the extra sub-word (λ_out | H_out) rides the
            // state channel; the telescope binds λ_final = |out| publicly
            // and the OWT validates the final pending word H.
            ((pc_o & ((1u64 << a) - 1))
                | (hal_o << a)
                | ((rec.retired as u64) << (a + 1)))
                | ((rec.lam_out as u64) << (a + 33))
                | (rec.hold_out << (a + 53))
        })
        .collect();
    let mut aux = AuxVectors::new(t);

    let mut x = [0u64; 64]; // D4: 64-cell file; cell 32 = tmp (x0 writes)
    x[2] = Layout::SP_INIT;
    let mut snap_pc = u32::MAX;

    for (cycle, rec) in records.iter().enumerate() {
        let row = &rec.row;
        let c = row.class as u32;
        let is_ecall = c == class::ECALL;
        if row.pc != snap_pc {
            snap_pc = row.pc;
        }
        let a7 = x[17];
        let a0 = x[10];
        let a1 = x[11];
        let rd_cell: usize = if row.rd == 0 { 32 } else { row.rd as usize };
        let rs1v = if is_ecall { a7 } else { rec.rs1v };
        let rs2v = if is_ecall { a0 } else { rec.rs2v };

        let cb = |k: u32| -> u64 { (c == k) as u64 };
        let opoh = |k: u32| -> u64 { (row.op as u32 == k) as u64 };
        let imm = row.imm;
        let rs2z = (row.rs2 == 0) as u64;
        let rs2zg = rs2z & (cb(class::ALU) | cb(class::OPW));
        let jsel = cb(class::JALR) & ((row.jalr_sub as u32 == jsubc::COMMIT_SEL) as u64);
        let jsela = cb(class::JALR) & ((row.jalr_sub as u32 == jsubc::COMMIT_ADD) as u64);
        // [wide-fuzz JALR-imm] The COMPUTE row's temp is rs1v + imm (the
        // dynamic target), so its ALU B-operand is the IMMEDIATE — same mux
        // position as LOAD/STORE/AUIPC/COMMIT rows. The old s_imm omitted
        // it, so the trace/circuit computed (rs1v + rs2v) & !1 for the temp
        // while the micro engine and register-file memory wrote
        // (rs1v + imm) & !1 — every JALR with imm not in {0, -1} (the only
        // values where the two agree for the reachable parities) broke the
        // regs-memory Rdv binding and the mosaic batch's round-0 sum check.
        let jcomp = cb(class::JALR) & ((row.jalr_sub as u32 == jsubc::COMPUTE) as u64);
        let s_imm =
            cb(class::LOAD) | cb(class::STORE) | cb(class::AUIPC) | jsel | jsela | jcomp | rs2zg;
        let raw = if s_imm != 0 { imm } else { rs2v };
        let neg =
            opoh(op::SUB) | opoh(op::SUBW) | opoh(op::SLT) | opoh(op::SLTU) | cb(class::BRANCH);
        let b_op = raw ^ (u64::MAX * neg);
        let a_op = if c == class::AUIPC {
            row.pc as u64
        } else {
            rs1v
        };
        let cin = neg;

        // ripple adder (c_{i+1} = maj(a_i, b_i, c_i))
        let mut carries = [0u64; 64];
        let sum = {
            let mut carry = cin;
            let mut s = 0u64;
            for i in 0..64 {
                let ai = (a_op >> i) & 1;
                let bi = (b_op >> i) & 1;
                s |= (ai ^ bi ^ carry) << i;
                carry = (ai & bi) | (ai & carry) | (bi & carry);
                carries[i] = carry;
            }
            s
        };
        let cout = carries[63];
        let andt = rs1v & raw;
        let eq12 = (rs1v == rs2v) as u64;
        let eq2z = (rs2v == 0) as u64;
        // The sign-difference bit uses the TRUE second operand (raw: the
        // sign-extended immediate on imm-form rows) — matching s1's cmp.sgn
        // (fresh-ELF battery: SLTI with negative imm).
        let sgn = ((rs1v >> 63) ^ (raw >> 63)) & 1;
        let lt1 = sgn & (rs1v >> 63);
        let ltu = 1 ^ cout;
        let lt2 = (1 ^ sgn) & ltu;
        let lt = lt1 | lt2; // disjoint by sgn

        // ecall decode over rs1v (= a7 on ecall rows)
        let kindz = ((rs1v >> 7) == 0) as u64;
        let eoh: [u64; 8] = [
            0,
            cb(class::ECALL) & kindz & ((rs1v & 0x7f) == 1) as u64,
            cb(class::ECALL) & kindz & ((rs1v & 0x7f) == 2) as u64,
            cb(class::ECALL) & kindz & ((rs1v & 0x7f) == 3) as u64,
            cb(class::ECALL) & kindz & ((rs1v & 0x7f) == 93) as u64,
            0,
            0,
            0,
        ];
        let exit93 = eoh[4] & eq2z;

        // input read (kind 2)
        let off = rs2v;
        let offz = ((off >> 6) == 0) as u64;
        let offlo = offz & (1 ^ ((off >> 5) & 1));
        let ecin = input_word(input32, off);

        // RSEL
        let (rselb, rselt) = if c == class::RSEL {
            let j = rsel_j(row.hlo, row.hhi);
            let shamt_src = rs2v; // D4: selector reads the tmp cell via the rs2 port
            let bsel = (shamt_src >> j) & 1;
            (bsel, if bsel == 1 { rs1v ^ rec.shift_out } else { 0 })
        } else {
            (0, 0)
        };

        // out-mux selects
        let alu_sel = |k: u32| cb(class::ALU) & opoh(k);
        let psp = cb(class::ALU) & opoh(op::PASS);
        let ldext = load_ext(rec.ram_r, (sum & 7) as u32, row.ldk as u32);
        let sels: [u64; 16] = [
            alu_sel(op::ADD) | alu_sel(op::SUB),
            alu_sel(op::XOR),
            alu_sel(op::OR),
            alu_sel(op::AND),
            alu_sel(op::SLT),
            alu_sel(op::SLTU),
            cb(class::OPW),
            cb(class::LUI) | psp,
            cb(class::AUIPC),
            cb(class::LOAD),
            cb(class::SHIFTI),
            cb(class::RSEL),
            cb(class::JAL) | jsel,
            cb(class::JALR) & ((row.jalr_sub as u32 == jsubc::COMPUTE) as u64),
            cb(class::ECALL) & eoh[1],
            cb(class::ECALL) & eoh[2],
        ];
        let out = if sels[0] != 0 {
            sum
        } else if sels[1] != 0 {
            rs1v ^ raw
        } else if sels[2] != 0 {
            rs1v | raw
        } else if sels[3] != 0 {
            rs1v & raw
        } else if sels[4] != 0 {
            lt
        } else if sels[5] != 0 {
            ltu
        } else if sels[6] != 0 {
            sext32(sum)
        } else if sels[7] != 0 {
            imm
        } else if sels[8] != 0 {
            sum
        } else if sels[9] != 0 {
            ldext
        } else if sels[10] != 0 {
            rec.shift_out
        } else if sels[11] != 0 {
            rs1v ^ rselt
        } else if sels[12] != 0 {
            // JAL / JALR-COMMIT_SEL link = pc + 4, carried as the ROM
            // constant in the row's imm field (set at virt build time with
            // true integer arithmetic). Fixes the disclosed JAL-link gap:
            // the old char-2 form (pc XOR 4) diverged from the ISA whenever
            // pc+4 carried past bit 2 (pc ≡ 4 mod 8) — lz4 j=94,242.
            imm
        } else if sels[13] != 0 {
            sum & !1
        } else if sels[14] != 0 {
            32
        } else if sels[15] != 0 {
            ecin
        } else {
            0
        };
        // D4: every value-producing row writes some cell (rd=0 → tmp=32).
        let weff = matches!(
            c,
            class::ALU
                | class::OPW
                | class::LUI
                | class::AUIPC
                | class::LOAD
                | class::SHIFTI
                | class::RSEL
                | class::JAL
                | class::JALR
        ) as u64
            | (is_ecall as u64 & (eoh[1] | eoh[2]));
        let rdv_seg = if weff != 0 { out } else { 0 };

        // [witness-diet DIET#1] SELT is gone: the out-mux products are no
        // longer witness columns (s2 outmux.seleq binds OUT directly).

        // taken
        let cond_flags = [eq12, 1 ^ eq12, lt, 1 ^ lt, ltu, 1 ^ ltu];
        // PASS rows carry taken.alu's T = OPOH[PASS] = 1, so their TAKEN
        // flag is 1; harmless: TAKB masks taken by BRANCH|JAL|ECALL classes
        // only. (fresh-ELF battery: rd=0 register shifts, FENCE.)
        // [DIET#1b] the old TAKP[6] product temp is gone.
        let psp_row = cb(class::ALU) & opoh(op::PASS);
        let taken = if c == class::BRANCH {
            cond_flags[(row.cond as usize).min(5)]
        } else if c == class::JAL || (c == class::JALR && row.jalr_sub != 0) || c == class::FAULT {
            1
        } else if is_ecall {
            exit93
        } else {
            0
        } | psp_row;
        debug_assert_eq!(
            (taken & !psp_row) != 0,
            rec.taken,
            "taken mismatch at cycle {cycle}"
        );

        let takb = taken & (cb(class::BRANCH) | cb(class::JAL) | cb(class::ECALL));
        let dtgt1 = ((rec.micro_pc as u64) + 1) & ((1u64 << a) - 1);
        let dtgt2 = if c == class::JALR && row.jalr_sub != 0 as u8 {
            records
                .get(cycle + 1)
                .map(|nx| nx.micro_pc as u64)
                .unwrap_or(0)
        } else {
            0
        };
        let jpc = cb(class::HALT) * (rec.micro_pc as u64);
        let jpca = (jsel | jsela) * dtgt2;

        // retired increment chain over the PRE-cycle counter value
        // (rec.retired is POST-cycle; the chain needs pre so that
        // retired_{j+1} = retired_j + retire_j):
        let retire = row.retire as u64;
        let retired = (rec.retired as u64).wrapping_sub(retire);
        let mut rcarry = [0u64; 32];
        {
            let mut cry = retire;
            for i in 0..32 {
                rcarry[i] = ((retired >> i) & 1) & cry;
                cry = rcarry[i];
            }
        }

        // tape
        let emit3 = eoh[3];
        let tape_len = a1 & 15; // n on emit rows (the EC_A1 third port)
        let _ = tape_len;

        // ---------------- row bits ----------------
        // [scale-memory DIET#6] ONE scratch row, zeroed per cycle and packed
        // into the flat PackedBits buffer at the row's end — the byte-per-bit
        // row Vecs (t heap chunks the arena never returns) are gone.
        r.fill(0);
        let put = |r: &mut Vec<u8>, col: u64, v: u64, width: u32| {
            for i in 0..width {
                r[(col + i as u64) as usize] = ((v >> i) & 1) as u8;
            }
        };
        put(&mut r, cols.pc as u64, rec.micro_pc as u64, a);
        let fb = row.to_bits(a);
        r[cols.fetch as usize..cols.fetch as usize + fb.len()].copy_from_slice(&fb);
        put(&mut r, cols.rs1v as u64, rs1v, 64);
        put(&mut r, cols.rs2v as u64, rs2v, 64);
        put(&mut r, cols.rdv as u64, rdv_seg, 64);
        let ram_r_seg = if c == class::STORE {
            rec.store_copy.0
        } else {
            rec.ram_r
        };
        put(&mut r, cols.ram_r as u64, ram_r_seg, 64);
        put(&mut r, cols.ram_wa as u64, rec.ram_wa as u64, 30);
        put(&mut r, cols.ram_wv as u64, rec.ram_wv, 64);
        put(&mut r, cols.shift_out as u64, rec.shift_out, 64);

        put(&mut r, cols.a(alu_bits::A, 0) as u64, a_op, 64);
        put(&mut r, cols.a(alu_bits::B, 0) as u64, b_op, 64);
        put(&mut r, cols.a(alu_bits::RAW, 0) as u64, raw, 64);
        // [witness-diet DIET#1b] T1/T2/D1 product temps are gone (s2
        // bmux.seleq/bmux.seleq0/amux.seleq/amux.seleq0 bind RAW and A by
        // select-equality on the s_imm / class[AUIPC] arms).
        r[cols.a(alu_bits::CIN, 0) as usize] = cin as u8;
        {
            let mut cv = 0u64;
            for i in 0..64 {
                cv |= carries[i] << i;
            }
            put(&mut r, cols.a(alu_bits::CARRY, 0) as u64, cv, 64);
        }
        put(&mut r, cols.a(alu_bits::SUM, 0) as u64, sum, 64);
        put(&mut r, cols.a(alu_bits::M1, 0) as u64, a_op & b_op, 64);
        {
            let mut m = 0u64;
            for i in 0..64 {
                let ai = (a_op >> i) & 1;
                let bi = (b_op >> i) & 1;
                let ci = if i == 0 { cin } else { carries[i - 1] };
                m |= (ci & (ai ^ bi)) << i;
            }
            put(&mut r, cols.a(alu_bits::MACT, 0) as u64, m, 64);
        }
        put(&mut r, cols.a(alu_bits::ANDT, 0) as u64, andt, 64);

        // decodes: [DIET#2] OPOH/CONDOH/SUBOH/LDKOH (+trees) are GONE from
        // the witness — they ride the PUBLIC ROM row now (fetch segment,
        // copied verbatim from row.to_bits above, Shout-authenticated).
        for (k, v) in eq0_tree6(row.rd as u64).iter().enumerate() {
            r[cols.a(alu_bits::WEO, 0) as usize + k] = *v;
        }
        for (k, v) in eq0_tree6(row.rs2 as u64).iter().enumerate() {
            r[cols.a(alu_bits::RS2Z, 0) as usize + k] = *v;
        }
        r[cols.a(alu_bits::RS2ZG, 0) as usize] = rs2zg as u8;
        {
            // LDSEL: eq3 of sum low bits, gated by class LOAD
            let (i3, r3) = decode_tree(sum & 7, 3);
            for (k, v) in i3.iter().enumerate() {
                r[cols.a(alu_bits::LDSEL_TREE, 0) as usize + k] = *v;
            }
            for (k, v) in r3.iter().enumerate() {
                r[cols.a(alu_bits::LDSEL, 0) as usize + k] = v & (c == class::LOAD) as u8;
            }
        }
        {
            // window LSELB: byte j of the 8-byte window at (low+j); gated by
            // class LOAD (LDSEL is one-hot over low bits, zero off-load).
            let low = (sum & 7) as u32;
            let mut v = 0u64;
            if c == class::LOAD {
                for j in 0..8u32 {
                    if low + j < 8 {
                        let pos = (low + j) as usize;
                        v |= ((ram_r_seg >> (8 * pos)) & 0xff) << (8 * j);
                    }
                }
            }
            put(&mut r, cols.a(alu_bits::LSELB, 0) as u64, v, 64);
        }
        let ldext_col = if c == class::LOAD { ldext } else { 0 };
        put(&mut r, cols.a(alu_bits::LDEXT, 0) as u64, ldext_col, 64);
        // [witness-diet DIET#1] LDSELPT/LDPT products are gone (s1
        // load.window/load.kindext bind LSELB/LDEXT by select-equality).

        // eq trees
        {
            let leaves: Vec<u8> = (0..64)
                .map(|i| (1 ^ ((rs1v >> i) & 1) ^ ((rs2v >> i) & 1)) as u8)
                .collect();
            let nodes = and_tree(&leaves);
            for (k, v) in nodes.iter().enumerate() {
                r[cols.a(alu_bits::EQ12, 0) as usize + k] = *v;
            }
            debug_assert_eq!(*nodes.last().unwrap(), eq12 as u8);
        }
        {
            let leaves: Vec<u8> = (0..64).map(|i| (1 ^ ((rs2v >> i) & 1)) as u8).collect();
            let nodes = and_tree(&leaves);
            for (k, v) in nodes.iter().enumerate() {
                r[cols.a(alu_bits::EQ2Z, 0) as usize + k] = *v;
            }
            debug_assert_eq!(*nodes.last().unwrap(), eq2z as u8);
        }
        r[cols.a(alu_bits::SGN, 0) as usize] = sgn as u8;
        r[cols.a(alu_bits::LT1, 0) as usize] = lt1 as u8;
        r[cols.a(alu_bits::LT2, 0) as usize] = lt2 as u8;
        {
            let mut v = 0u64;
            for (k, s) in sels.iter().enumerate() {
                v |= s << k;
            }
            put(&mut r, cols.a(alu_bits::SELS, 0) as u64, v, 16);
        }
        put(&mut r, cols.a(alu_bits::OUT, 0) as u64, out, 64);
        // [witness-diet DIET#1b] TAKP is gone: flags.TAKEN is bound by s1
        // taken.eq/taken.alu/taken.zero select-equality (the PASS arm is
        // class[ALU]·OPOH[PASS], folded into taken.alu).
        r[cols.a(alu_bits::TAKJ, 0) as usize] =
            (cb(class::JALR) * (((row.jalr_sub as u64) >= 1) as u64)) as u8;
        r[cols.a(alu_bits::TAKB, 0) as usize] = takb as u8;
        r[cols.a(alu_bits::EXIT93, 0) as usize] = exit93 as u8;
        r[cols.a(alu_bits::HLATCH, 0) as usize] = ((1 ^ rec.halted as u64) & exit93) as u8;
        r[cols.a(alu_bits::RSELB, 0) as usize] = rselb as u8;
        if c == class::RSEL {
            let j = rsel_j(row.hlo, row.hhi) as usize;
            for k in 0..6usize {
                r[cols.a(alu_bits::RSELBT, k as u32) as usize] =
                    if k == j { rselb as u8 } else { 0 };
            }
        }
        // [DIET#1b] RSELT is gone; the guarded arm bit RSELG = SELS[11]·RSELB
        // carries the outer select for s2 outmux.rsel1/rsel0.
        r[cols.a(alu_bits::RSELG, 0) as usize] = ((c == class::RSEL) as u64 & rselb) as u8;
        r[cols.a(alu_bits::JSEL, 0) as usize] = jsel as u8;
        r[cols.a(alu_bits::JSELA, 0) as usize] = jsela as u8;
        put(&mut r, cols.a(alu_bits::JPC, 0) as u64, jpc, 32);
        put(&mut r, cols.a(alu_bits::JPCA, 0) as u64, jpca, 32);
        let jseq = if c != class::JALR && row.retire {
            row.npc_nt as u64
        } else {
            0
        };
        put(&mut r, cols.a(alu_bits::JSEQ, 0) as u64, jseq, 32);
        let inc = if !row.retire && c != class::HALT {
            dtgt1
        } else {
            0
        };
        put(&mut r, cols.a(alu_bits::INC, 0) as u64, inc, 32);
        r[cols.a(alu_bits::RETNE, 0) as usize] =
            ((c != class::JALR) as u64 * (row.retire as u64)) as u8;
        r[cols.a(alu_bits::INCG, 0) as usize] =
            ((!row.retire as u64) * ((c != class::HALT) as u64)) as u8;
        put(&mut r, cols.a(alu_bits::DTGT1, 0) as u64, dtgt1, 32);
        put(&mut r, cols.a(alu_bits::DTGT2, 0) as u64, dtgt2, 32);
        {
            // PCINC[i] = pc_{i+1}-carry chain: pc & ((1<<i+1)-1) == all-ones
            let mut v = 0u64;
            let mut cry = 1u64;
            for i in 0..a as usize {
                cry &= ((rec.micro_pc >> i) & 1) as u64;
                v |= cry << i;
            }
            put(&mut r, cols.a(alu_bits::PCINC, 0) as u64, v, 32);
        }
        r[cols.a(alu_bits::JCOMP, 0) as usize] = jcomp as u8;
        {
            let mut v = 0u64;
            for i in 0..32 {
                v |= rcarry[i] << i;
            }
            put(&mut r, cols.a(alu_bits::RCARRY, 0) as u64, v, 32);
        }
        // [DIET#1b] WDEL is gone (s2 pc.wdel/pc.wdel0 bind state_out.pc by
        // TAKB select-equality; the trace's state_out write below already
        // carries the same npc delta).
        {
            // KINDZ: 57 leaves ¬rs1v_{7+i}, i=0..56; root = node 55.
            let leaves: Vec<u8> = (7..64).map(|i| (1 ^ ((rs1v >> i) & 1)) as u8).collect();
            let nodes = and_tree(&leaves);
            for (k, v) in nodes.iter().enumerate() {
                r[cols.a(alu_bits::KINDZ, 0) as usize + k] = *v;
            }
            debug_assert_eq!(*nodes.last().unwrap(), kindz as u8);
        }
        {
            // KINDEQ: 4 kinds × eq over low 7 bits (6 internals each).
            let mut v = 0u64;
            for (k, val) in [1u64, 2, 3, 93].iter().enumerate() {
                let leaves: Vec<u8> = (0..7)
                    .map(|i| (1 ^ ((rs1v >> i) & 1) ^ ((val >> i) & 1)) as u8)
                    .collect();
                let nodes = and_tree(&leaves);
                for (j, nd) in nodes.iter().enumerate() {
                    v |= (*nd as u64) << (6 * k + j);
                }
                debug_assert_eq!(
                    *nodes.last().unwrap() as u64,
                    ((rs1v & 0x7f) == *val) as u64
                );
            }
            put(&mut r, cols.a(alu_bits::KINDEQ, 0) as u64, v, 24);
        }
        {
            // OFFZ: 58 leaves ¬rs2v_{6+i}, i=0..57 → 57 internals.
            let leaves: Vec<u8> = (6..64).map(|i| (1 ^ ((rs2v >> i) & 1)) as u8).collect();
            let nodes = and_tree(&leaves);
            for (k, v) in nodes.iter().enumerate() {
                r[cols.a(alu_bits::OFFZ, 0) as usize + k] = *v;
            }
            debug_assert_eq!(*nodes.last().unwrap(), offz as u8);
        }
        r[cols.a(alu_bits::OFFLO, 0) as usize] = offlo as u8;
        {
            let (i5, r5) = decode_tree(off & 31, 5);
            for (k, v) in i5.iter().enumerate() {
                r[cols.a(alu_bits::OH32_TREE, 0) as usize + k] = *v;
            }
            for (k, v) in r5.iter().enumerate() {
                r[cols.a(alu_bits::OH32, 0) as usize + k] = *v;
            }
        }
        {
            let ohr = if offlo != 0 { 1u64 << (off & 31) } else { 0 };
            put(&mut r, cols.a(alu_bits::OHR, 0) as u64, ohr, 32);
        }
        // [witness-diet DIET#1] OFFP products are gone (s1 ecall.window/
        // ecall.zero bind ECIN by select-equality).
        put(&mut r, cols.a(alu_bits::ECIN, 0) as u64, ecin, 64);
        put(&mut r, cols.a(alu_bits::EC_A1, 0) as u64, a1, 64);
        {
            let (i4, r4) = decode_tree(a1 & 15, 4);
            // slots 0..7 ↔ LEN values 1..=8 (k = j+1); roots gated by emit3.
            for j in 0..8usize {
                let k = j + 1;
                for (n, v) in i4[k * 3..k * 3 + 3].iter().enumerate() {
                    r[cols.a(alu_bits::TAPEOH_TREE, 0) as usize + j * 3 + n] = *v;
                }
                r[cols.a(alu_bits::TAPEOH, 0) as usize + j] = r4[k] & (emit3 != 0) as u8;
            }
        }
        // [DIET#1b] WEFFP is gone: flags.WEFF is bound by s1
        // weff.k1/k2/zero select-equality; the flags row below carries the
        // same value. TAPEP products are gone too (DIET#1: s1 tape.byte/
        // tape.zero bind TAPE.BYTES by mask select-equality).

        // flags
        r[cols.fl(flags_bits::HALTED) as usize] = rec.halted as u8;
        r[cols.fl(flags_bits::VALID) as usize] = row.retire as u8;
        {
            let mut v = 0u64;
            for (k, e) in eoh.iter().enumerate() {
                v |= e << k;
            }
            put(&mut r, cols.fl(flags_bits::ECALL_OH) as u64, v, 8);
        }
        r[cols.fl(flags_bits::EQ) as usize] = eq12 as u8;
        r[cols.fl(flags_bits::LT) as usize] = lt as u8;
        r[cols.fl(flags_bits::LTU) as usize] = ltu as u8;
        r[cols.fl(flags_bits::TAKEN) as usize] = taken as u8;
        r[cols.fl(flags_bits::STORE_EN) as usize] = rec.store_en as u8;
        r[cols.fl(flags_bits::WEFF) as usize] = weff as u8;
        put(&mut r, cols.fl_retired(0) as u64, retired, 32);

        // store_copy / lowbits ([repr stage 2] the emit rows carry their
        // own store: lane 0, w-1 = min(a+n,8)-1; guest stores decode the
        // ROM width mode to w-1 = (1<<mode)-1)
        put(&mut r, cols.store_old(0) as u64, rec.store_copy.0, 64);
        put(&mut r, cols.store_src(0) as u64, rec.store_copy.1, 64);
        {
            let wmode = if emit3 != 0 {
                // recompute from the StepRecord's store geometry
                (((rec.lowbits >> 3) & 7) + 1).min(8) as u64 - 1
            } else if c == class::STORE {
                ((1u64 << (row.width & 3)) - 1)
            } else {
                (row.width & 3) as u64
            };
            let low3 = if emit3 != 0 { 0u64 } else { sum & 7 };
            put(&mut r, cols.low_addr(0) as u64, low3, 3);
            put(&mut r, cols.width_mode(0) as u64, wmode, 3);
        }
        // [repr stage 2] the emit-store aux words: OH8A (emit-gated decode
        // of λ[0:3]), OHW (window lanes), CO (crossing), AW (len-masked
        // a0), PW (placed at lanes), OW (overflow view), and the λ adder
        // carry chain — all bound by s1 emit.* rows.
        // WEX: the output-window exclusion tree over the row's ram_wa bits
        // (bit 29 ∧ bits 20..28 zero) — filled on EVERY row (ungated rows).
        {
            let wa30 = (rec.ram_wa as u64) & ((1u64 << 30) - 1);
            let mut prev = ((wa30 >> 29) & 1) as u8;
            for i in (20..29u32).rev() {
                prev &= 1 - ((wa30 >> i) as u8 & 1);
                r[cols.a(alu_bits::WEX, i - 20) as usize] = prev;
            }
        }
        // OH8A tree: per lane 2 nodes (t0 = l0·l1, t1 = t0·l2) over the
        // λ low bits — UNGATED (the s1 tree rows are ungated; λ = 0 on
        // non-emit rows makes every lane's eq3 well-defined, root gated).
        {
            let lam_bits = rec.lam as u64;
            for k in 0..8u32 {
                let lb = |j: u32| -> u8 {
                    if ((k >> j) & 1) == 1 {
                        ((lam_bits >> j) & 1) as u8
                    } else {
                        1 - ((lam_bits >> j) & 1) as u8
                    }
                };
                let t0 = lb(0) & lb(1);
                let t1 = t0 & lb(2);
                r[cols.a(alu_bits::OH8A_TREE, k * 2) as usize] = t0;
                r[cols.a(alu_bits::OH8A_TREE, k * 2 + 1) as usize] = t1;
            }
        }
        if emit3 != 0 {
            let lam_in = rec.lam as u64;
            let ap = (lam_in & 7) as u32; // a
            let n = (a1 & 15) as u32;
            let a0w = rs2v; // the emission value (the remapped rs2v = a0)
            // OH8A one-hot of a
            for k in 0..8u32 {
                r[cols.a(alu_bits::OH8A, k) as usize] = (k == ap) as u8;
            }
            // OHW window [a, min(a+n,8))
            for b in 0..8u32 {
                r[cols.a(alu_bits::OHW, b) as usize] =
                    (b >= ap && (b - ap) < n && b < 8) as u8;
            }
            // CO crossing
            r[cols.a(alu_bits::CO, 0) as usize] = (ap as u32 + n > 8) as u8;
            // AW: a0 bytes [0,n)
            for i in 0..8u32 {
                for bit in 0..8u32 {
                    r[cols.a(alu_bits::AW, 8 * i + bit) as usize] = if i < n {
                        ((a0w >> (8 * i + bit)) & 1) as u8
                    } else {
                        0
                    };
                }
            }
            // PW: AW rotated to lanes (PW_b = AW_{b-a})
            for b in 0..8u32 {
                let src_i = b as i64 - ap as i64;
                for bit in 0..8u32 {
                    r[cols.a(alu_bits::PW, 8 * b + bit) as usize] = if src_i >= 0 && src_i < 8 {
                        r[cols.a(alu_bits::AW, 8 * (src_i as u32) + bit) as usize]
                    } else {
                        0
                    };
                }
            }
            // OW: overflow view (OW_i = AW_{8-a+i})
            for i in 0..8u32 {
                let src_i = 8 - ap + i;
                for bit in 0..8u32 {
                    r[cols.a(alu_bits::OW, 8 * i + bit) as usize] = if src_i < 8 {
                        r[cols.a(alu_bits::AW, 8 * src_i + bit) as usize]
                    } else {
                        0
                    };
                }
            }
            // NY + the λ carry chain
            for i in 0..4u32 {
                r[cols.a(alu_bits::NY, i) as usize] = ((a1 >> i) & 1) as u8;
            }
            r[cols.a(alu_bits::LCARRY, 0) as usize] = 0;
            let lam_out = rec.lam_out as u64;
            for i in 0..20u32 {
                let carry_in = ((r[cols.a(alu_bits::LCARRY, i) as usize] as u64) & 1) == 1
                    || (i == 0 && false);
                let _ = carry_in;
                let x = (lam_in >> i) & 1;
                let y = if i < 4 { (a1 >> i) & 1 } else { 0 };
                let c = (lam_out >> i) & 1;
                let sum_xy = x ^ y;
                if i < 4 {
                    let lca = sum_xy & ((lam_out >> i) & 1 ^ 0) & 0; // computed below
                    let _ = lca;
                    // recompute properly: carry_out = maj(x,y,c_in)
                    let c_in = if i == 0 {
                        0u64
                    } else {
                        ((r[cols.a(alu_bits::LCARRY, i) as usize] as u64) & 1)
                    };
                    let ca = sum_xy & c_in;
                    let cb = x & y;
                    let carry_out = ca ^ cb;
                    r[cols.a(alu_bits::LCA, i) as usize] = ca as u8;
                    r[cols.a(alu_bits::LCB, i) as usize] = cb as u8;
                    if i + 1 <= 20 {
                        r[cols.a(alu_bits::LCARRY, i + 1) as usize] = carry_out as u8;
                    }
                    let expect = x ^ y ^ c_in;
                    debug_assert_eq!(c, expect, "emit λ adder bit {i}");
                } else {
                    let c_in = ((r[cols.a(alu_bits::LCARRY, i) as usize] as u64) & 1);
                    let carry_out = x & c_in;
                    if i + 1 <= 20 {
                        r[cols.a(alu_bits::LCARRY, i + 1) as usize] = carry_out as u8;
                    }
                    debug_assert_eq!(c, x ^ c_in, "emit λ carry bit {i}");
                }
            }
        }

        debug_assert_eq!(rdv_seg, if weff != 0 { out } else { 0 });
        // v2.1 state segments: state_in = this row's (pc, halted, retired);
        // state_out from the precomputed tape; inc = XOR.
        // st_in.retired is the PRE-cycle counter (== flags.retired), so the
        // increment chain retired_{j+1} = retired_j + retire_j holds on the
        // segments; `retired` (line above) is exactly the pre value.
        let st_in = ((rec.micro_pc as u64 & ((1u64 << a) - 1))
            | ((rec.halted as u64) << a)
            | (retired << (a + 1)))
            | ((rec.lam as u64) << (a + 33))
            | (rec.hold << (a + 53));
        let st_out = state_out_word[cycle];
        put(&mut r, cols.state_in as u64, st_in & ((1u64 << (a + 33)) - 1), a + 33);
        put(&mut r, cols.state_out as u64, st_out & ((1u64 << (a + 33)) - 1), a + 33);
        put(
            &mut r,
            cols.inc_state as u64,
            (st_in ^ st_out) & ((1u64 << (a + 33)) - 1),
            a + 33,
        );
        // [repr stage 2] the extra sub-word lives past 64 packed bits:
        // fill λ/H bits explicitly (state_in/out AND inc_state's extra bits).
        for i in 0..20u32 {
            let li = ((rec.lam >> i) & 1) as u8;
            let lo = ((rec.lam_out >> i) & 1) as u8;
            r[cols.st_in_lam(i) as usize] = li;
            r[cols.st_out_lam(i) as usize] = lo;
            r[cols.st_inc(cols.a_rom + 33 + i) as usize] = li ^ lo;
        }
        for i in 0..64u32 {
            let hi = ((rec.hold >> i) & 1) as u8;
            let ho = ((rec.hold_out >> i) & 1) as u8;
            r[cols.st_in_hold(i) as usize] = hi;
            r[cols.st_out_hold(i) as usize] = ho;
            r[cols.st_inc(cols.a_rom + 33 + 20 + i) as usize] = hi ^ ho;
        }

        w.pack_row(cycle, &r);

        // ---------------- aux ----------------
        // CONVENTION (binding for the memory arguments, degenerate d=width
        // decomposition): each oh_* row stores the INDEX/ADDRESS BITS —
        // component k is the one-hot of bit k over {0,1}, whose 1-slot is
        // the bit itself (the 0-slot is its complement). oh_rs1/2/rd: 6
        // bits of the 64-cell index; oh_ramr/ramw: 30 bits of the word
        // address. inc_*: bitwise XOR increments (64 bits).
        let putbits = |v: &mut Vec<u8>, base: usize, width: usize, val: u64| {
            for k in 0..width {
                v[base + k] = ((val >> k) & 1) as u8;
            }
        };
        putbits(&mut aux.oh_rs1, cycle * 6, 6, rec.rs1_idx as u64);
        putbits(&mut aux.oh_rs2, cycle * 6, 6, rec.rs2_idx as u64);
        let (wr_cell, wr_val) = if is_ecall && weff != 0 {
            (10usize, out)
        } else if weff != 0 {
            (rd_cell, rdv_seg)
        } else {
            (usize::MAX, 0)
        };
        if wr_cell != usize::MAX {
            putbits(&mut aux.oh_rd, cycle * 6, 6, wr_cell as u64);
            for i in 0..64 {
                aux.inc_regs[cycle * 64 + i] = (((x[wr_cell] ^ wr_val) >> i) as u8) & 1;
            }
        }
        if c == class::LOAD || rec.store_en {
            let wa = if c == class::LOAD {
                (sum as u32) & !7
            } else {
                rec.ram_wa
            };
            let wa = (wa as u64) & ((1u64 << 30) - 1);
            putbits(&mut aux.oh_ramr, cycle * 30, 30, wa);
        }
        if rec.store_en {
            let wa = (rec.ram_wa as u64) & ((1u64 << 30) - 1);
            putbits(&mut aux.oh_ramw, cycle * 30, 30, wa);
            let inc = rec.store_copy.0 ^ rec.ram_wv;
            for i in 0..64 {
                aux.inc_ram[cycle * 64 + i] = ((inc >> i) & 1) as u8;
            }
        }
        // ---------------- shadow write-back ----------------
        if is_ecall {
            if eoh[1] != 0 {
                x[10] = 32;
            } else if eoh[2] != 0 {
                x[10] = out;
            }
        } else if weff != 0 {
            x[rd_cell] = rdv_seg;
        }
    }

    Trace {
        w_bits: w,
        aux,
        layout,
    }
}
