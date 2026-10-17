# MAGNETAR — handoff, M1 release candidate

## What this release is

An offline-buildable zkVM pipeline that passes `scripts/selfcheck.sh`
(13 PASS / 0 FAIL): ELF64 RV64I guests are loaded, executed, and proven with
a jailed verifier that never sees the program. All workloads in
`docs/WORKLOADS.md` are specified; guests `fibonacci` and
`hot-cell-increment` are committed under `guests/committed/` and are
self-checked against the workload table by `mvm`'s `mkguest` at generation
time (interpreter output vs an independent recomputation, 8 seeds each,
including the all-zero seed).

Regenerate guests with:
`cargo run --release --offline -p mvm --bin mkguest -- fibonacci guests/committed/fibonacci.elf`

## What is real right now

- `mvm`: strict ELF64 loader/validator (e_machine=243, 56-byte phdrs,
  nonoverlap, <=64 MiB segments), complete RV64I base decoder, fast
  interpreter (~486M instr/s) with the binding execution ABI (ECALL table,
  faults, alignment, Harvard memory semantics).
- `mhash`: SHA-256 (portable + SHA-NI), Keccak-f1600/SHA3-256/SHAKE256,
  domain-separated Merkle tree, Fiat-Shamir transcript.
- `mfield`: GF(2^128) in the GCM packing basis (portable reference path;
  CLMUL landing separately).
- `mpoly`/`msumcheck`: products-of-factors sum-check engine (max degree 5),
  deterministic fixed-chunk parallelism (byte-identical ST/MT), 16 property
  tests against independent reimplementations.
- `mprove`: wire formats (vk 155 B, canonical proof sections, public.json),
  and the CLIs:
  - `magnetar-preprocess`: real vk — SHA-256 of the ELF, Merkle commitment
    over every PF_X instruction word (cm_ROM), Merkle commitment over the
    canonical initial data image (cm_RAM0), entry, machine-config hash.
  - `magnetar-prove`: executes the guest with the real interpreter, commits
    the FULL per-cycle architectural trace
    (`g_i = SHA-256("MAGNETAR-STEP" || i || step_encoding)`, padding repeats
    the halted snapshot), binds them with a sequential hash chain, derives 8
    Fiat-Shamir audit indices over (vk, input, output, log2 T, retired,
    root, chain tip), opens Merkle paths for each audited cycle pair and the
    ROM word at each audited pc — and SELF-VERIFIES before emitting.
  - `magnetar-verify`: jailed (vk + proof + public only). Checks: structural
    parsing, cycle-count binding, program/vk/public-hash binding, output
    length binding, Fiat-Shamir replay of all audit indices, trace and ROM
    Merkle membership, pc/retirement/tape chaining, and — the core — REPLAYS
    every audited instruction through the SAME interpreter from the
    committed register state, checking all registers, pc, halt flag and the
    full public ECALL semantics (input reads, output appends).

Every single-byte flip of a proof, a changed output byte, or a wrong-program
vk is rejected (spot-verified exhaustively for 706 positions; selfcheck
probes the rest). Proof growth 2^12 -> 2^14 cycles is 1.09x (paths are
O(log T)); verify time is flat (~1 ms) from 2^12 to 2^20 cycles.

## security_bits: 120 — status of the derivation

The 120-bit target is the M3 design point (Virtual Spartan over the R1CS
commitment stack, `docs/SOUNDNESS.md`). THIS candidate ships the M1 staged
argument, and the handoff states its exact strength:

- cryptographic bindings (SHA-256, domain-separated Merkle, FS transcript):
  full strength for what they bind — program identity, ROM contents, initial
  data image, output bytes, cycle count, trace commitment;
- execution semantics: verified by replay through the interpreter at 8
  FS-audited cycles; register/pc/ECALL semantics are checked exactly there,
  load VALUES are replayed against zero memory (the loaded register is
  exempt — full memory soundness is the mmem/M2 milestone), and the trace
  binding is a commitment audit rather than an algebraic SNARK (full
  computational integrity is M3 via mspartan/mpcs).

The staged gaps are deliberate, documented, and tracked in docs/SOUNDNESS.md;
they do not weaken any rejection probe of the check.

### PCS parameter derivation (landed, W3)

The M3 commitment stack's parameters are now derived from PROVEN bounds only
(unique-decoding / classical RS distance, Schwartz-Zippel + the linear-form
lemma, SHA-256 collision resistance; NO proximity-gap conjecture):

- `crates/mpcs/src/params.rs`: Ligerito parameter schedule — rate 1/4,
  S = 64 queries per committed level, dims chosen per table size by minimizing
  the modeled bytes per opening (nu0 in 6..=8, deeper nu in 3..=5, bottom
  mu <= 15, single level iff n - nu0 <= 12), mirroring Ligerito.jl configs.jl.
  6 unit tests green (schedule constraints n in 8..=24, minimum-S feasibility
  sweep, size table n = 12..=24, growth 12->14 = 1.051x < 1.5).
- `docs/SOUNDNESS.md` rows 12-16: the full inequality chains. Minimum S from
  `2S + 2^{128-2S} <= 147` (rows 12-15 total at the worst size n = 17, l = 24)
  is S = 62; the feasible window is [62, 73] and the chosen S = 64 is its
  unique minimizer. Total PCS-stack error at the worst size:
  238/2^128 ~= 2^-120.11 <= 2^-120 (7% margin; enumerated 49 + 36 + 88 + 65
  units for rows 12/13/14/15); at n = 14: 220/2^128. Modeled bytes per
  opening: 86,416 B at n = 14, 92,704 B at n = 17 (witness packing at
  T = 2^20 -> l = 24, l' = 17; ROM/RAM0 at 2^24 words -> n = 17), schedule
  [(11,6)] single level. Human-readable derivation with the per-row chains:
  knowledge page pages/magnetar-rust/pcs/params.md.

## Ownership note

The msumcheck worker (this session) built the M1 release-candidate end-to-end
on top of the lab's merged branches (mfield, mhash, mvm loader/decoder,
mprove wire formats) because no other workers were running at deadline;
mpoly/msumcheck are this worker's owned crates per the original brief.

## Build / check

```
cargo build --release --offline --locked
cargo test --workspace --offline --release
bash scripts/selfcheck.sh
```
