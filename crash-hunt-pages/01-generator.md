# Crash-hunt — the mass randomized RV64I generator (s27)

kind: process
owner: s27 crash-hunt (supervised-manager-109f001673f0)
artifacts (committed on runs/magnetar-rust-20261022a/supervised-manager-109f001673f0):
- scripts/gen-fuzz-rv64i.py — the generator (deterministic seeds)
- scripts/refint-rv64i.py — an INDEPENDENT pure-Python RV64I interpreter (the model authority)
- scripts/fuzz-rv64i-run.sh — the batched driver (preprocess -> prove -> verify, classified)

## Design

Draws are VALID BY CONSTRUCTION in the commission's ABI class: ELF64
ET_EXEC, e_machine=243, 56-byte phdrs, nonoverlapping PT_LOADs below
2^32 (each <= 64 MiB), one RX code segment + 1-3 RW segments drawn from
address CLASSES, random 4-aligned entry.

- CODE: a CONCRETE-STATE WALKER emits all 47 uncompressed RV64I base
  instructions with every register and memory value tracked at
  generation time: dense op-imm/bitwise/shift mixes (shamt 0,1,7,31,32,
  48,63 incl. the W forms), reg-reg ALU, LUI/AUIPC pairs, every LOAD
  width (LB/LH/LW/LWU/LD/LBU/LHU) and STORE width (SB/SH/SW/SD) at
  tracked naturally-aligned addresses, all six branches with KNOWN
  outcomes over dead-code fillers (taken and untaken), JAL hops (link
  tracked, +4 and over dead fillers), a fully-tracked AUIPC+JALR ret
  hop, bounded loops with known trip counts, FENCE, x0 writes.
- ECALLS: ECALL-1; ECALL-2 at offsets 0..39 (offsets >= 32 read the
  zero tail — the "zero-length region" class); ECALL-3 with EVERY
  length 1..=8 at varied word phases a in 0..7 (repeated and
  mixed-width emissions into overlapping window words, exact-8
  boundaries, crossings at each a, dense tail bursts); ~30% of
  emissions emit a COMPUTED register's value so ALU/shift/load bugs
  flow into the OUTPUT STREAM (this made the model check able to catch
  value bugs — the f3 encoder bug was invisible to output checks).
- DATA CLASSES: low-nonzero (< 2^28, inside the RAM0 window),
  window-region BSS in [2^29, 2^29+1MiB) with runtime stores (the
  rc17/rc18 crash class), mid BSS (2^28..2^29), high BSS (>= 2^30 —
  exercises the stack-aliasing space), and gap-high-nonzero (nonzero
  initial data above 2^28 — the documented RAM0 clean-rejection class).
- HALTING: early/mid/late; never-halting draws end in a self-loop
  (jal x0, 0) and expect the budget-cap rejection.

## The model stack (three independent computations)

1. the walker's bookkeeping (expect.tsv modelout),
2. refint-rv64i.py (the authority — an independent interpreter),
3. the prover's public output.
The driver compares prover vs refint; walker == prover != refint is
classified genbug (offline triage), never a prover crash.

## The validation discipline that paid off

Cross-checking walker vs refint LOCALLY (no gate time) caught SIX real
generator bugs before any prove ran: address-register clobbering (SAFE_
DST now excludes x2 and the x20-23 bases), lui/addi 64-bit truncation
(the konst fallback + exactness assert), unreachable konst values
(0x5a5a-class), the untracked LI32 jalr target (replaced by a tracked
auipc+jalr hop), LUI/AUIPC sign-extension, and the SRLI/SRAI f3=5
encoder bug — which the PROVER's strict gate caught in the pilot (an
f3=1 SRAI is illegal RV64I) while the output-only model check could
not see it. ~5% of draws still diverge walker-vs-refint on register
values (control flow and emission sites align); the authority split
makes those harmless.

## Pilot result (gate, rc19 + this branch)

96 draws at --cycles 1024: pass=63 (prove+verify ACCEPT, output ==
refint), expected=32 (RAM0-window rejections + budget-cap nohalts),
genbug=1, CRASH=0. Throughput ~4.8 draws/min on one Beelink.
