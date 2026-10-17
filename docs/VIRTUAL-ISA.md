# VIRTUAL-ISA — the Magnetar virtual-instruction layer (BINDING SPEC)

Owner: vm-rom. Status: M1 draft, frozen for the ROM row schema; amended by
D4 (64-cell register file, tmp = cell 32; selector via tmp; sel_snap
dropped; register fields 6-bit) and D5 (is_block_head MSB; JALR eff_pc
witness + the gated by-pc Shout instance). This document
binds (a) the virtual instruction classes and their exact semantics, (b) the
ROM row bit layout, (c) the complete expansion table for RV64I, (d) the
micro-pc assignment algorithm, (e) a worked example. `mvm::virt`,
`mvm::rom`, `mvm::micro` implement exactly this. Changes to this file are
proposed through the director, never by silently diverging.

Layering: RV64I program --expand--> virtual instructions (one ROM row each)
--micro-execute--> per-virtual-cycle StepRecords (the witness rows the circuit
consumes). Expansion is a PURE function of the program bytes; the ROM is a
function of the program only (paper §5.5 bytecode table).

Notation: `x[i]` is architectural register i (x0 hardwired to 0, writes
discarded), `pc` is the RV64I byte address of the source instruction, `sext`
sign-extends, `sext32(v) = sign-extend of the low 32 bits of v to 64 bits`,
`low32(v) = v & 0xffff_ffff`, `>>a` arithmetic right shift, `>>l` logical.

**Register-file cells (D4, binding).** The microarchitecture maintains a
64-cell register file. Cells 0..31 are the architectural x0..x31; cell 32 is
`tmp`; cells 33..63 are reserved and permanently zero (no row may name
them, enforced by the ROM self-check). The rd/rs1/rs2 fields of a ROM row
are 6-bit cell indices. Reads of cell 0 are forced 0. ANY architectural
write with rd = x0 stores its value into cell 32 (tmp = the most recent
discarded-write value); this is architecturally invisible but is the
selector pathway of register shifts (§1.5).

## 1. Virtual instruction classes (16 one-hot lanes)

| lane | class      | rows per use | semantics (one virtual cycle) |
|-----:|------------|--------------|-------------------------------|
| 0    | ALU        | 1            | `x[rd] = alu_op(op, rs1v, rs2v or sext imm)` (64-bit domain); op PASS = the no-register-read immediate row (FENCE, and rd=x0 register shifts, D4) |
| 1    | OPW        | 1            | `x[rd] = sext32(low32(alu_op))` for ADDW/SUBW (ADDIW is ADDW with imm) |
| 2    | LUI        | 1            | `x[rd] = imm` (imm = sext64(imm20<<12)) |
| 3    | AUIPC      | 1            | `x[rd] = pc + sext64(imm20<<12)` (pc = this row's source pc, a ROM column) |
| 4    | LOAD       | 1            | addr = (rs1v + sext imm) mod 2^32; alignment fault per width; read DMEM; `x[rd] = ext(kind)` |
| 5    | STORE      | 1            | addr likewise; store into a PF_X range faults; DMEM[addr] = low width bytes of rs2v |
| 6    | SHIFTI     | 1            | `x[rd] = shift_out` = static routing (kind, amount) of rs1v (BinaryRouter) |
| 7    | RSEL       | 1 (x6/block) | packed select: `x[rd] = b ? shift_out : rs1v`, `b` = selector bit (below) |
| 8    | BRANCH     | 1            | `taken = cond(rs1v, rs2v)`; next micro-pc from the npc pair |
| 9    | JAL        | 1            | `x[rd] = pc+4`; next micro-pc = map[pc + sext(imm)] (taken slot) |
| 10   | JALR       | 2 (pair)     | COMPUTE then COMMIT (below) |
| 11   | ECALL      | 1            | the ECALL table (a7 decode, a0/a1 operands); npc_taken = HALT row |
| 12   | HALT       | 1            | terminal self-loop row; only ECALL's taken path names it |
| 13   | FAULT      | 1            | always faults (EBREAK expansion) |
| 14   | PAD        | many         | padding rows, unreachable, self-loop, retire=0 |
| 15   | reserved   | —            | must be zero |

### 1.1 ALU ops (`alu_op`, 4 bits; ALU/OPW rows)

| code | op    | formula (R-form) / I-form uses sext imm in place of rs2v |
|-----:|-------|-----------------------------------------------------------|
| 0    | ADD   | rs1v + rs2v (mod 2^64) |
| 1    | SUB   | rs1v − rs2v |
| 2    | XOR   | rs1v ^ rs2v |
| 3    | OR    | rs1v \| rs2v |
| 4    | AND   | rs1v & rs2v |
| 5    | SLT   | (rs1v as i64) < (rs2v as i64) ? 1 : 0 |
| 6    | SLTU  | rs1v < rs2v (unsigned) |
| 7    | ADDW  | sext32(low32(rs1v) + low32(op2)) — class OPW |
| 8    | SUBW  | sext32(low32(rs1v) − low32(op2)) — class OPW |
| 9    | PASS  | rdv = imm (no register read; FENCE and rd=x0 register shifts expand to PASS with rd=x0, imm=0) |
| 10–15| —     | reserved (row invalid) |

Immediate forms (ADDI/SLTI/SLTIU/XORI/ORI/ANDI/ADDIW) set `imm_form=1` in the
expander and the op applies to `sext(imm)`; SLTIU compares against
`sext(imm) as u64` (RISC-V: sign-extend then treat as unsigned).

### 1.2 LOAD kinds (`ldk`, 3 bits; LOAD rows)

| code | kind | width | extension | alignment (else `Fault::LoadMisaligned`) |
|-----:|------|-------|-----------|------------------------------------------|
| 0    | LB   | 1     | sign      | any address |
| 1    | LH   | 2     | sign      | addr % 2 == 0 |
| 2    | LW   | 4     | sign      | addr % 4 == 0 |
| 3    | LD   | 8     | none      | addr % 8 == 0 |
| 4    | LBU  | 1     | zero      | any |
| 5    | LHU  | 2     | zero      | addr % 2 == 0 |
| 6    | LWU  | 4     | zero      | addr % 4 == 0 |

Harvard read model (binding, from `elf.rs`): DMEM = non-X PT_LOAD images +
zero fill everywhere below 2^32. A load NEVER sees IMEM bytes; a load whose
address falls in an X range reads the zero fill (X and data ranges are
disjoint by validation). `ram_r` (witness) = the 64-bit LE word at
`addr & !7` of DMEM; the sub-word value is extracted in-circuit from
`addr[0..3)` (bit selects).

### 1.3 STORE widths (`width`, 2 bits; STORE rows)

| code | kind | width | alignment |
|-----:|------|-------|-----------|
| 0    | SB   | 1     | any |
| 1    | SH   | 2     | addr % 2 == 0 |
| 2    | SW   | 4     | addr % 4 == 0 |
| 3    | SD   | 8     | addr % 8 == 0 |

Faults: `StoreMisaligned`, `StoreToImem` if `[addr, addr+width)` intersects
any X range. Witness: `ram_wa = addr & !7`; `ram_wv` = new 64-bit word;
`store_copy = (old_word, rs2v)` (direct segment, bound to the virtual
originals, read by BinaryRouter-stores); `lowbits = addr[0..3) | width<<3`;
`inc = old XOR new` routed per (width, lowbits) by Rst (paper §5.4).

### 1.4 Shift kinds (EXACTLY FOUR; frozen selector math)

**FROZEN (D2-rev, lead):** the selector space is 16×16 one-hots — 256
routings, exactly four kinds, with the W forms decomposing via the sext32
rows of the expansion table; the earlier "+48-bit widening" proposal is
CANCELLED and must not be reintroduced.

**Amount masks (RV64I spec, binding):** the 64-bit register forms SLL/SRL/SRA
take the amount from `rs2[5:0]` (6 bits, 0..63); the W register forms
SLLW/SRLW/SRAW take it from `rs2[4:0]` (5 bits, 0..31). Immediate forms carry
their amount in the instruction (6-bit shamt for RV64 shifts, 5-bit for W).

A routing maps every output bit to exactly one source bit (or the constant-0
source); the (hlo,hhi) selector pair (below) names it. The frozen encoding
`hlo = kind*4 + (amount>>4)` stays one-hot-16 only for kind ≤ 3, so the kind
space is exactly four:

| kind | name | routing of source x, amount s |
|-----:|------|-------------------------------|
| 0    | SLL  | `x << s` (64-bit) |
| 1    | SRL  | `x >>l s` (64-bit) |
| 2    | SRA  | `x >>a s` (64-bit; fills with bit 63) |
| 3    | SRLW | `sext32(low32(x) >>l s)`, s ≤ 31 |

The W shifts decompose over these four kinds plus an explicit sext32 ALU row
`ADDIW rd, ·, 0` (op ADDW, imm 0 — `sext32(v + 0)`), via the identities:
- `SLLIW(s) = sext32 ∘ SLL(s)` and `SLLW(s) = sext32 ∘ SLL(s)` — truncation
  to 32 bits commutes with left shifts (low bits fill with zero).
- `SRAIW(s) = SRA(s) ∘ sext32` and `SRAW(s) = SRA(s) ∘ sext32` — the 64-bit
  SRA fills with bit 63 while the W fill is bit 31, so the sext32 must come
  FIRST (afterwards bits 63..32 replicate bit 31 and the two agree).
- `SRLW(s)` composes with NEITHER order (low32(x>>s) keeps x[32..], and
  (sext32(x))>>l s drags the sign replica down), so it is kind 3.

Step composition (register shifts): the RSEL steps apply conditionally by
2^j; kinds 0/1/2 compose as plain 64-bit shifts; kind-3 steps compose
(sext32∘low32 is idempotent under further logical right shifts of the low
window), and the SRLW/SLLW block appends one trailing sext32 row so the
shamt=0 case (no step fires) still truncates — the trailing sext32 is
idempotent for shamt ≥ 1. The 64-bit forms use six steps (j = 0..5, tmp
holds rs2[5:0] after the &63 mask); the W forms use five steps (j = 0..4 —
the &31 mask zeroes tmp bit 5, so no dead step is emitted; D4/D6).

Selector-pair encoding (frozen): routing index = kind(4) × amount(64) =
4 × 64 = 256 routings (arithmetic consistent with the frozen 16×16
selector space); `hlo = kind*4 + (amount>>4)` (16 one-hot values),
`hhi = amount & 15` (16 one-hot values). The ROM stores each as a 16-bit
one-hot pattern (1<<value). SHIFTI/RSEL rows carry a one-hot pair; every
other class carries hlo=hhi=0 (all-zero = "no shift this cycle", matching
paper §5.4: Qsh identically zero when no shift).

### 1.5 RSEL — the packed-select micro-step (frozen; D4 selector path)

`b · D = OUT'`: with `rs1v` = current chain value `cur`, `D = shift_out` =
the row's fixed routing (kind, amount=2^j) applied to rs1v, selector `b` =
bit j of the shift amount, and `rdv = b ? D : rs1v` written to x[rd].

Selector source (binding, D4): `b = bit j of SHAMT`, `SHAMT = tmp` = the
value the block's prologue row stored in cell 32, namely
`(block-entry value of x[rs2]) & mask` with mask = 63 (64-bit forms,
rs2[5:0]) or 31 (W forms, rs2[4:0] per D6). The prologue is
`ALU{op=AND, imm_form=1, rd=x0, rs1=shift.rs2, imm=mask}`: its discarded
rd=x0 write stores the masked shamt into tmp. Every RSEL row of the block
carries `rs2 = 32` — a NORMAL read of tmp through the rs2 port (the 6-bit
cell index 32) — so the selector bit `b = rs2v[j]` is a SAME-ROW witness
constraint (both are row-j witness segments; no cross-row constraint, no
snapshot machinery: the block writes only x[rd] after the prologue, so tmp
is stable, and the prologue reads x[rs2] before any chain write — correct
even when rs2 == rd).

Register-shift block layouts (frozen shapes; D4; W amounts are
`rs2[4:0]` — "lower 5 bits of rs2", spike `RS2 & 0x1f` — per the Q3
resolution, consistent with §1.4's s ≤ 31):

- rd = x0 (the result is discarded): a SINGLE PASS row
  `ALU{op=PASS, rd=x0, imm=0}`, retire=1 (lead addendum to D4).
- SLL / SRL / SRA (kinds 0/1/2; 7 rows):
  1. `ALU{op=AND, imm_form=1, rd=x0, rs1=shift.rs2, imm=63}` — computes
     `rdv = SHAMT` as a witness row; the rd=x0 write stores it into tmp
     (architecturally invisible; exists so the shamt word is a per-block
     witness value readable by the following rows).
  2–7. six `RSEL{kind, j=0..5, rd=shift.rd, rs1 = shift.rs1 (step 0) then
     shift.rd (steps 1..5), rs2=32}`.
- SLLW (kind 0, sext AFTER; 7 rows): row 1 = the AND prologue with
  imm=31; rows 2–6 = five `RSEL{SLL}` (j=0..4, rs1 = shift.rs1 at step 0
  then rd); row 7 = `ALU{ADDW, imm_form=1, rd, rs1=rd, imm=0}` (sext32 of
  the chain result; idempotent when unneeded).
- SRLW (kind 3; 7 rows): row 1 = the AND prologue (imm=31); rows 2–6 =
  five `RSEL{SRLW}` (j=0..4); row 7 = the trailing sext32 `ALU{ADDW, rd,
  rs1=rd, imm=0}` (supplies the truncation when shamt = 0 and no step
  fires; idempotent otherwise).
- SRAW (kind 2, sext FIRST; 7 rows): row 1 = the AND prologue (imm=31);
  row 2 = `ALU{ADDW, rd, rs1=shift.rs1, imm=0}` (rd = sext32 of the
  source); rows 3–7 = five `RSEL{SRA}` (j=0..4) whose step 0 reads
  rs1-field = rd (the sexted value).

W register shifts use `shamt = rs2[4:0]` (RISC-V spec; 5 bits — D6), so
the imm=31 mask zeroes tmp bit 5 and the five steps j=0..4 compose every
W amount; no dead j=5 step is emitted. Both families keep the frozen
7-row block bound.

In every form: step 0 reads the original operand from x[shift.rs1] (or the
sexted value in x[rd] for SRAW) — nothing has written it yet; later steps
chain through x[shift.rd] (read-before-write within each row). Only
x[shift.rd] is ever written after the prologue, and the last row's write is
the architectural write of the RV64I shift, so boundary state is exact.
`retire` is set only on the last row.

### 1.6 BRANCH (1 row)

`cond` (3 bits): 0=BEQ,1=BNE,2=BLT,3=BGE,4=BLTU,5=BGEU (signed for BLT/BGE).
`taken = cond(rs1v, rs2v)`; next micro-pc = taken ? npc_taken : npc_notTaken
with npc_taken = map[pc + sext(imm)], npc_notTaken = map[pc+4] (see §4 for
placeholder rules). `taken` is a witness flag bit.

### 1.7 JAL (1 row)

`x[rd] = pc + 4`; taken=1; next micro-pc = npc_taken = map[pc + sext(imm)];
npc_notTaken = map[pc+4].

### 1.8 JALR pair (2 rows; the only multi-row class besides RSEL)

- `JALR sub=COMPUTE (jalr_sub=0)`: `t = (rs1v + sext(imm)) & !1`; writes
  x[rd] = t (write discarded if rd = x0 — see COMMIT_ADD). rdv = t is the
  witness. npc slots = the block's COMMIT row. retire=0.
- `JALR sub=COMMIT_SEL (jalr_sub=1)`, used when rd ≠ x0: reads rs1-field =
  rd (the stored t); `pc' = rs1v & !1`; `x[rd] = pc + 4` (read t first,
  then overwrite — same-row read-before-write). taken=1. Next micro-pc is
  DYNAMIC: map[pc']; the stored npc pair carries the fallthrough block as an
  in-table placeholder and is ignored by circuit and executor (flag:
  dynamic next-pc). retire=1.
- `JALR sub=COMMIT_ADD (jalr_sub=2)`, used when rd = x0 (the `ret` form):
  re-reads the ORIGINAL x[rs1] (COMPUTE wrote nothing); `pc' = (rs1v +
  sext(imm)) & !1`; link discarded. Dynamic next-pc as above. retire=1.

Why two commit variants: the pair must flow t from COMPUTE to COMMIT through
the register file; the only boundary-safe slot is rd (its final value is the
link pc+4). When rd = x0 the COMPUTE write is discarded (lands in tmp, D4),
so COMMIT re-reads the untouched rs1 and re-adds imm (one extra adder use;
no extra row).

`eff_pc` witness (D5, binding): every JALR-COMMIT row's StepRecord carries
`eff_pc` = the in-row computed dynamic target `(rs1v + imm) & !1` —
COMMIT_SEL computes it from the stored t (rs1v), COMMIT_ADD re-adds imm to
the original base. The computation is 64-bit-safe per the AUIPC ruling: it
is done in u64, and a target ≥ 2^32 faults `Fetch::FetchOutsideImem`
BEFORE any truncation (a truncating wrap could alias a valid in-image pc —
unsound); a target < 2^32 that is misaligned (bit 1 set after the !1
mask) faults `Fetch::FetchMisaligned` and one outside IMEM faults
`Fetch::FetchOutsideImem`, both via the normal fetch validation. The
RESOLVED next micro-pc (map[eff_pc]) is not a row field: it goes to
state_out.micro_pc of the executing cycle.

Runtime validity of the dynamic target: pc' must be 4-aligned and inside an
X segment (i.e. in the pc→micro-pc map); otherwise the executor faults
`FetchMisaligned` / `Fault::FetchOutsideImem`. Circuit realization of the
dynamic lookup map[pc'] (D5, memory-lead-owned): a GATED BY-PC Shout
instance — a one-hot selection over the ROM rows keyed on the pc column.
The instance is gated to JALR-COMMIT cycles (the gate is the row's
class ∧ jalr_sub ≠ COMPUTE flag); the selected row must satisfy
`pc_col == eff_pc'` (32-bit equality with the cycle's eff_pc witness);
`state_out.npc` = the selected row's index (which IS map[eff_pc], a block
head by construction); and the selected row's `is_block_head` column reads
1 — the D5 flag exists precisely so this instance can prove it landed on
a block head. Coordination with the memory worker is recorded in the
questions page (Q2 resolved by this instance).

### 1.9 ECALL (1 row)

Decodes a7 = x17 in-circuit (one-hot kind bits; `ecall_kind` witness field):
- a7=1: `x10 = 32` (INPUT_LEN).
- a7=2: `n = min(8, 32 − off)` with `off = x10` (off ≥ 32 → n=0);
  `x10 = LE64(input[off..off+n])` zero-padded right.
- a7=3: `1 ≤ x11 ≤ 8` else `Fault::EcallBadLen`; append the low x11 bytes of
  x10 (LE) to the public output; exceeding 1 MiB faults (`OutputOverflow`).
  Witness: `tape_val` = those bytes packed LE, `tape_len` = x11.
- a7=93: halt iff x10 == 0 (`Fault::ExitNonzero` otherwise); on halt the row
  retires, `taken=1`, next micro-pc = npc_taken = HALT row.
- other a7: `Fault::EcallInvalidA7`.

npc_notTaken = fallthrough block (taken on a7∈{1,2,3}); npc_taken = HALT row
index for every ECALL row (the taken slot is selected by the runtime flag
a7==93 ∧ a0==0, so a non-halting ECALL never follows it).

### 1.10 HALT row

Index 2^a_rom − 1 (last row of the pow2-padded table). npc pair = its own
index (self-loop). Class HALT, retire=0. Reached ONLY from the ECALL row's
taken path: no other row's npc fields may equal the HALT index (self-check).
Halted-state padding: after the halting ECALL cycle, every further virtual
cycle repeats `halted_record` (micro_pc = HALT index, halted=1, retired
constant) until the cycle budget.

### 1.11 FAULT row (EBREAK)

Executing it raises `Fault::Ebreak{pc}`. retire=1 (unreachable in a valid
execution: faults cannot be proven).

## 2. ROM row bit layout

Fixed width W_row = 178 + 2·a_rom bits (a_rom = log2 of the padded row
count). D4 widened the register fields from 5 to 6 bits (cell indices) and
dropped the former sel_snap bit (its role is covered by the tmp cell); D5
adds the 1-bit is_block_head MSB. The derived formula below follows
mechanically from the field table — the task's provisional "179/180 +
2·a_rom" figures are inconsistent with these binding ranges (175 + 3 − 1
+ 1 = 178; see the vm questions page). Fields, LSB-first, bit ranges
[lo, hi):

| range              | width    | field |
|--------------------|----------|-------|
| [0, 16)            | 16       | class one-hot (bit k = "class lane k") |
| [16, 22)           | 6        | rd — 6-bit cell index (0..31; a rd=x0 write stores into cell 32) |
| [22, 28)           | 6        | rs1 — 6-bit cell index (0..31 architectural, 32 tmp) |
| [28, 34)           | 6        | rs2 — 6-bit cell index (0..31 architectural, 32 tmp) |
| [34, 98)           | 64       | imm — two's-complement 64-bit, sign-extended, bit i = imm bit i (canonical placement: value as u64) |
| [98, 98+a)         | a        | npc_notTaken (micro-pc index) |
| [98+a, 98+2a)      | a        | npc_taken |
| [98+2a, 114+2a)    | 16       | hlo one-hot pattern |
| [114+2a, 130+2a)   | 16       | hhi one-hot pattern |
| [130+2a, 132+2a)   | 2        | store width (SB=0..SD=3) |
| [132+2a, 136+2a)   | 4        | alu_op |
| [136+2a, 139+2a)   | 3        | cond (branch) |
| [139+2a, 142+2a)   | 3        | ldk (load kind) |
| [142+2a, 144+2a)   | 2        | jalr_sub (0 compute, 1 commit-sel, 2 commit-add) |
| [144+2a, 145+2a)   | 1        | retire (last row of an RV64I block) |
| [145+2a, 177+2a)   | 32       | pc — RV64I byte address of the source instruction (AUIPC/JAL/JALR-link data; also the JALR dynamic-lookup key column) |
| [177+2a, 178+2a)   | 1        | is_block_head (D5) — 1 on the FIRST row of every RV64I instruction's block; 0 elsewhere (never on PAD/HALT) |

`is_halt` is the class-one-hot bit 12 (exposed as its own RomCol). Unused
fields of a class are ZERO (canonical): e.g. an ALU row has width=0,
ldk=0, cond=0, jalr_sub=0, hlo=hhi=0; a STORE row has alu_op=0 etc.
Register fields of rows that do not read that operand are 0. No row may
name a reserved cell (33..63), and rd never names 32 (rd=x0 writes route
to cell 32 by convention); both are ROM self-check errors.

Row width formula: W_row(a) = 16 + 3·6 + 64 + 2a + 2·16 + 2 + 4 + 3 + 3
+ 2 + 1 + 32 + 1 = 178 + 2a.

## 3. Complete expansion table (every RV64I mnemonic)

Block = the contiguous micro-pc rows of one RV64I instruction; fallthrough =
next block start. `retire` on the LAST row of each block only.

| RV64I | block rows |
|-------|-----------|
| LUI rd, imm20 | `LUI{rd, imm=sext64(imm20<<12)}` |
| AUIPC rd, imm20 | `AUIPC{rd, imm=sext64(imm20<<12), pc}` |
| ADDI/SLTI/SLTIU/XORI/ORI/ANDI rd, rs1, imm | `ALU{op, imm_form=1, rd, rs1, imm=sext(imm)}` |
| SLLI/SRLI/SRAI rd, rs1, sh6 | `SHIFTI{kind∈{0,1,2}, amount=sh6, rd, rs1}` |
| ADDIW rd, rs1, imm | `ALU{op=ADDW, imm_form=1, rd, rs1, imm=sext(imm)}` (1 row) |
| SLLIW rd, rs1, sh5 | `SHIFTI{kind=0, amount=sh5, rd, rs1}` then `ALU{ADDW, rd, rs1=rd, imm=0}` (sext AFTER; 2 rows) |
| SRLIW rd, rs1, sh5 | `SHIFTI{kind=3, amount=sh5, rd, rs1}` (1 row) |
| SRAIW rd, rs1, sh5 | `ALU{ADDW, rd, rs1, imm=0}` then `SHIFTI{kind=2, amount=sh5, rd, rs1=rd}` (sext FIRST; 2 rows) |
| ADD/SUB/AND/OR/XOR/SLT/SLTU rd, rs1, rs2 | `ALU{op, imm_form=0, rd, rs1, rs2}` |
| ADDW/SUBW rd, rs1, rs2 | `ALU{op=ADDW/SUBW, imm_form=0, rd, rs1, rs2}` |
| SLL/SRL/SRA rd, rs1, rs2 | rd=x0: `ALU{PASS, rd=x0, imm=0}` (1 row); else 7 rows per §1.5: AND 63 prologue + 6 RSEL (kind∈{0,1,2}, rs2=32) |
| SLLW/SRLW/SRAW rd, rs1, rs2 | rd=x0: `ALU{PASS, rd=x0, imm=0}` (1 row); else 7 rows per §1.5 (AND 31 prologue + 5 RSEL (rs2=32) + one sext32 row; SRAW takes the sext32 first) |
| LB..LWU rd, rs1, imm | `LOAD{ldk, rd, rs1, imm=sext(imm)}` |
| SB/SH/SW/SD rs2, rs1, imm | `STORE{width, rs1, rs2, imm=sext(imm)}` |
| BEQ..BGEU rs1, rs2, imm | `BRANCH{cond, rs1, rs2, imm=sext(imm), pc}` |
| JAL rd, imm | `JAL{rd, imm=sext(imm), pc}` |
| JALR rd, rs1, imm | rd≠x0: `JALR{COMPUTE, rd, rs1, imm}`, `JALR{COMMIT_SEL, rd, treg=rd}`; rd=x0: `JALR{COMPUTE, x0, rs1, imm}`, `JALR{COMMIT_ADD, rs1, imm}` |
| FENCE | `ALU{op=PASS, rd=x0, imm=0}` (no-op) |
| ECALL | `ECALL{pc}` |
| EBREAK | `FAULT{pc}` |

Expansion length bounds: 1 row for everything except immediate W-shifts
SLLIW/SRAIW (2), register shifts (7; or 1 when rd = x0), and JALR (2).
Max = 7 (frozen).

Field values: unused operand registers are 0; npc pairs per §1; selector
pairs per §1.4. The RSEL rows of a register-shift block carry rs2 = 32
(the tmp cell; D4) — no other row names cell 32, and no row names a
reserved cell (33..63).

## 4. Micro-pc assignment (dense, deterministic, program-only)

1. Order the PF_X segments by base address (ties impossible: ranges are
   disjoint). Walk each segment's bytes at 4-byte aligned offsets while
   `off + 4 ≤ len`; decode each word (any invalid word ⇒ `ExpansionError`:
   the program is not a conforming RV64I image).
2. Append each instruction's block rows in decode order; block b occupies
   micro-pcs [m_b, m_b + len_b); `map[pc_b] = m_b`. The first row of every
   block carries `is_block_head = 1` (D5); PAD/HALT rows never do. Blocks
   are dense: m_{b+1} = m_b + len_b. Zero rows are skipped (no gaps).
3. `entry_micro_pc = map[entry]`; entry must be 4-aligned, inside an X
   segment, and decoded (else `ExpansionError`).
4. npc resolution: `npc(pc) = map[pc]` when pc is a decoded in-X word; else
   the FALLTHROUGH PLACEHOLDER = the next block's start (or the block's own
   start for the final block). A placeholder is never followed at runtime:
   the executor recomputes the architectural next pc and faults
   (FetchMisaligned / FetchOutsideImem) before using it. Only reachable,
   non-faulting executions are proven.
5. Padding: a_rom = ceil(log2(unpadded_rows + 1)); rows [n, 2^a_rom) are PAD
   rows (self-loop npc, retire=0); row 2^a_rom − 1 is the HALT row. Block
   starts and every stored npc are < 2^a_rom; only ECALL npc_taken names
   2^a_rom − 1.

Determinism: the assignment reads only the X-segment bytes (sorted) — same
program bytes ⇒ identical ROM bit-for-bit.

## 5. Worked example: fibonacci loop, row by row

Guest (RV64I, one X segment at 0x1000, data at 0x2000; a0=x10 holds x,
a1=x11 holds y; loop 16+(a&31) times controlled by a2=x12):

```
pc=0x1000  addi a2, a2, 16        # loop count low bits (seed a in a2 at entry)
0x1004  ld   a3, 0(a0)            # (illustrative loads/stores on 0x2000 data)
0x1008  addi a3, a3, 1
0x100c  sd   a3, 0(a0)
... loop body: t = x + y; x = y; y = t; a2 -= 1; bnez a2, body
```

Take the three-instruction core `x = y; y = x_old + y; a2 -= 1`:

```
pc=0x1010  add  a5, a0, a1        # a5 = x + y
0x1014  addi a0, a1, 0            # x = y
0x1018  addi a2, a2, -1           # a2 -= 1
0x101c  bnez a2, 0x1010           # loop
0x1020  ecall ...                 # emit + exit
```

Expansion (a_rom counted over the whole program; here assume the four blocks
start at micro-pc 0):

| micro-pc | row | fields | retire | npc (nt, t) |
|---------:|-----|--------|--------|-------------|
| 0 | ALU ADD rd=a5 rs1=a0 rs2=a1 | — | 1 | (1, 1) |
| 1 | ALU ADD imm_form rd=a0 rs1=a1 imm=0 | — | 1 | (2, 2) |
| 2 | ALU ADD imm_form rd=a2 rs1=a2 imm=−1 | — | 1 | (3, 3) |
| 3 | BRANCH BNE rs1=a2 rs2=x0 imm=−12 pc=0x101c | — | 1 | (4, 0) |

Row 3's npc_notTaken = 4 (the ECALL block), npc_taken = map[0x1010] = 0. The
ECALL block's row: npc_notTaken = its fallthrough, npc_taken = HALT index.

A register shift in the same program, `sllw a4, a4, a6` (rs2 ≠ rd),
expands (D4 shape: AND 31 prologue writing SHAMT into tmp, five kind-0
steps reading their selector from tmp (rs2=32), trailing sext32; the chain
rides x[rd] from step 0, so rs1=a4 in every step here — step 0 reads the
original x[a4], nothing wrote it):

| micro-pc | row | retire |
|---------:|-----|--------|
| m+0 | ALU AND imm_form rd=x0 rs1=a6 imm=31 (rdv = SHAMT witness; tmp = rs2[4:0]) | 0 |
| m+1 | RSEL kind=SLL j=0 rd=a4 rs1=a4 rs2=32 | 0 |
| m+2 | RSEL kind=SLL j=1 rd=a4 rs1=a4 rs2=32 | 0 |
| m+3 | RSEL kind=SLL j=2 rd=a4 rs1=a4 rs2=32 | 0 |
| m+4 | RSEL kind=SLL j=3 rd=a4 rs1=a4 rs2=32 | 0 |
| m+5 | RSEL kind=SLL j=4 rd=a4 rs1=a4 rs2=32 | 0 |
| m+6 | ALU ADDW imm_form rd=a4 rs1=a4 imm=0 (sext32 of the chain) | 1 |

For contrast, a 64-bit `sll a4, a5, a6` carries the AND 63 prologue
(`ALU{AND, rd=x0, rs1=a6, imm=63}`, rdv = SHAMT witness, tmp = rs2[5:0])
in front of SIX RSEL{SLL} rows (j=0..5, rs2=32), and `sraw a4, a5, a6`
opens with the AND 31 prologue followed by the sext32 row
(`ALU{ADDW, rd=a4, rs1=a5, imm=0}`) before its five RSEL{SRA} rows. A
register shift with rd = x0 (any kind) collapses to the single PASS row.

Virtual-cycle accounting: fibonacci retires I RV64I instructions; V = Σ
block lengths of executed instructions (+ halt padding), ≤ 7·I + pad.

## 6. Witness-interface summary (for the circuit worker)

Per virtual cycle the micro-executor emits `StepRecord`
(`mvm::micro`): micro_pc, row, rs1_idx, rs2_idx, rd_idx (the 6-bit cell
indices the row actually uses, 0..63 — D4; they mirror the row's
rd/rs1/rs2 fields so 6-bit one-hots bind 1:1 to the ROM columns), rs1v,
rs2v, rdv, ram_r, ram_wa, ram_wv, eff_pc (D5: the JALR-COMMIT dynamic
target witness; 0 elsewhere), shift_out, taken, halted, ecall_kind
(0 none, 1,2,3, 93), store_en, store_copy, lowbits, tape_val, tape_len,
retired (after the cycle).
These map 1:1 onto the virtual/direct segments of the witness registry in
docs/ARCHITECTURE.md (`rs1v`,`rs2v`,`rdv` virtual; `ram_*` virtual;
`shift_out` virtual; `store_copy`,`lowbits`,`tape` direct; `flags` = taken /
halted / ecall-kind / retire / retired counter; `pc`+`fetch` = micro_pc + the
decoded ROM columns via Shout).

Open circuit items (tracked in the vm questions page, not blockers):
Q1 RESOLVED by D4 (the selector snapshot became the tmp cell — a normal
same-row read through the rs2 port; no cross-row constraint remains);
Q2 RESOLVED by D5 (the gated by-pc Shout instance of §1.8, memory-lead
owned).
