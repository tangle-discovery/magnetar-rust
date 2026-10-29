# Crash-hunt — the prover's exit-1 surface, enumerated (rc19 code, s27)

kind: process
owner: s27 crash-hunt (supervised-manager-109f001673f0)
date: 2026-10-28
scope: every nonzero-exit path a prove/preprocess/verify invocation can take, and whether the check (which shows STDOUT only) can name it. Audited on rc19 (2b76983) plus my branch's two mirror-gap closures (05f17bc).

## The full exit-1 surface of magnetar-prove (c3 scheme)

All failures flow through run() returning Err(String) to the main Err
branch (magnetar-prove.rs): prints to BOTH stdout and stderr at rc19
(s26's mirror). The Err sources, in pipeline order:

1. read {program} / read {input} — fs errors.
2. input longer than 32 bytes; --cycles must be a positive integer.
3. load {program} — mvm::elf::load rejections (ELF rejected: phdr
   type / memsz / vaddr above 2^32 / filesz greater than memsz / offset
   past EOF / overlapping PT_LOADs; entry outside IMEM).
4. preprocess — (a) the STRICT RV64I gate: "program contains non-RV64I
   words: expansion: ..." (a non-base word in PF_X, or an entry that is
   not a decoded 4-aligned IMEM word); (b) "data segment byte lies
   above the committable initial-image window (2^25 words)" — the RAM0
   limit (nonzero initial data at or above 2^28 bytes); (c) nonzero
   initial data at address 0..8 (RAM cell 0 is the memory model's
   default port on non-memory rows).
5. prove_c3 "guest run: ..." — executor FAULTS (fetch misaligned /
   fetch outside IMEM / decode invalid / load-store misaligned / store
   into IMEM / ebreak / ecall a7 invalid / ecall-3 bad len / output
   overflow / exit nonzero) and the budget cap (a guest that has not
   halted by 2^24 doubled cycles).
6. the wide-fuzz RAM-alias guards in prove_c3_with_records — clean
   rejections when two runtime accesses (or a dseg word) alias the same
   2^27-word RAM cell from different real addresses (2^30 apart), or a
   store makes RAM cell 0 nonzero.
7. "internal: self-check failed: ..." — the prover's own jailed
   re-verification of its proof (the rc17 crash class reached exactly
   here: "mosaic batch: round 0 sum check failed").

Plus PANICS (unwrap/assert/index) — stderr-only by default. At rc19 the
prover had NO panic hook; my 05f17bc adds one that mirrors
"magnetar-prove: PANIC: ..." to stdout (the one remaining messageless
class inside prove).

## magnetar-preprocess

The Err branch was STDERR-ONLY at rc19 (the one gap in s26's mirror —
found by this audit); 05f17bc adds the stdout line
"magnetar-preprocess: FAIL: ...". Its Err sources: the strict RV64I
gate and the RAM0-window rejections (same as prove's item 4; the
alias/cell-0 guards live in prove, not preprocess).

## magnetar-verify

REJECT prints to both streams at rc19. Rejections: file reads, vk
parse, public JSON parse, proof framing, and every per-stage verify
error (twist/router/shout/OWT/mosaic/PCS plus the output binding).

## Exit-2 surfaces (usage/flag errors) — stderr-only, left as-is

The check always passes well-formed flags; noted for completeness.

## Why this enumeration matters

The rc17/rc18 verdicts ("the prover crashed, nonzero 1, at 1,024
cycles, draw 0. It printed no panic or error message the check can
show") were class 5 above — a LEGAL guest faulting StoreToOutput,
printed to stderr only. rc19 removed the fault (flat memory) and
mirrored classes 1-7 to stdout; 05f17bc closed the preprocess Err and
prove panic gaps. Any FUTURE messageless exit-1 must now be a genuinely
silent failure (a std::process::exit(1) with no print — none exists in
the tree: the only explicit process::exit calls are in mkguest, a
guest-builder tool).
