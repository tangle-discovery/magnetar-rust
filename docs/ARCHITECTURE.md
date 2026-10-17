# Magnetar-rust architecture

Clean-room Rust implementation of Magnetar (Setty, ePrint 2026/2423): a transparent,
hash-based, post-quantum zkVM for RV64I at 120 bits of provable security, with
BinarySpartan / Virtual Spartan / BinaryTwist / BinaryShout / BinaryRouter /
MosaicPCS-over-Ligerito, and SHA-256 Fiat–Shamir throughout.

Sources (mounted at `inputs/sources/` in the director's session; read them there or
from Knowledge pages):
- `magnetar-2026-2423.txt` — the paper (authoritative).
- `binius-pcs-2024-504.txt` — Diamond & Posen, tower-basis packing, ring switching.
- `ligerito-2025-1187.txt` — Ligerito PCS (garbled glyphs; readable structure) plus
  `Ligerito.jl/` reference implementation (Julia) as the tie-breaker.

## Non-negotiable product constraints (from the check)

1. Three CLIs: `target/release/magnetar-preprocess --program P.elf --vk vk.bin`,
   `magnetar-prove --program P.elf --input seed.bin --cycles N --proof out.bin --public out.json`,
   `magnetar-verify --vk vk.bin --cycles N --proof proof.bin --public public.json`.
   The verifier NEVER sees the program. vk < 4096 bytes.
2. Guests: little-endian ELF64 `ET_EXEC`, `e_machine=243`, `e_flags=0`, 56-byte phdrs,
   nonoverlapping `PT_LOAD` below 2^32, ≤64 MiB per segment; `PF_X` = immutable
   instruction memory; data = segments + BSS + zero-init; stores into IMEM fault;
   regs zero except `sp=0xfffff000`; entry `e_entry`; uncompressed RV64I only;
   naturally aligned loads/stores; 4-byte aligned fetch; no M/A/F/D/C, no privileged
   or CSR ops; FENCE no-op; EBREAK faults; every retired instruction (incl. ECALL)
   costs one cycle; exit within `--cycles N` (padding repeats halted state); faults
   and nonzero exits are invalid executions (cannot be proven).
   ECALL (reads `a7`): 1 → `a0=32`; 2 → read ≤8 input bytes at offset `a0`,
   zero-pad right, LE u64 into `a0` (offset ≥32 gives 0); 3 → append low `a1`
   bytes of `a0` LE to public output, `1<=a1<=8`, output ≤ 1 MiB; 93 → halt iff `a0=0`.
3. `magnetar.json` manifest, `handoff.md`, offline build (`cargo build --release
   --offline --locked`), **std-only, zero external crates** (no vendor dir needed).
4. Soundness probes: any flipped proof byte, changed output, or wrong-program vk must
   be rejected. Proof growth 2^12→2^14 cycles must stay far under 4x; verify-time
   growth 2^12→2^20 must stay ≤8x. Hidden fresh RV64I ELFs are proved too, so the
   prover must accept ANY conforming ELF, not just our 15.
5. `security_bits: 120` declared with derivation in `handoff.md`.

## Workspace layout

```
crates/
  mfield      GF(2), GF(2^128) (K) tower/poly arithmetic, PCLMUL fast path, Frobenius
  mhash       SHA-256 (sha_ni + soft), SHA-256- Merkle, Fiat–Shamir transcript
  mpoly       multilinear utils: eq tables, eval, bind, packed bit-polys
  msumcheck   sum-check prover/verifier over K (generic over summand DAGs)
  mpcs        Ligerito commit/open, MosaicPCS layout+lift+batch, ring switching
  mspartan    R1CS, SIMD R1CS, Spartan reductions, Virtual Spartan (dual relation)
  mmem        BinaryTwist, BinaryShout, BinaryRouter (+ one-hotness refined check)
  mvm         RV64I emulator, ELF loader/validator, virtual-instruction expansion,
              ROM (bytecode table) builder; guest conformance tests
  marith      CPU arithmetization: the two base SIMD R1CS structures, witness
              builder from a virtual trace, segment layout
  mprove      end-to-end preprocess/prove/verify assembly + the three CLI bins
guests/       per-workload Rust sources, linker script, committed RV64I ELFs
```

Dependency DAG (strict, no cycles): mfield ← mhash ← mpoly ← msumcheck ← mpcs;
mfield→mspartan; mvm ← marith ← mprove; mmem over mfield/mpoly/msumcheck.

## Field decision

K = GF(2^128). Elements are `u128` in the **public packing basis** β_0..β_127 where
β_j is the field element whose packed coordinates are the unit vector e_j, so packing
128 witness bits into one element is a reinterpret cast. Choose the tower so that the
tower basis equals the polynomial basis of x^128+x^7+x^2+x+1 (GCM pentanomial), which
makes CLMUL+fold the multiply; verify by constructing the tower explicitly in tests
and cross-checking against a naive quadratic-extension implementation. Frobenius
x↦x^2 and its iterates are precomputed GF(2)-linear maps (bit tricks), needed by the
one-hotness refinement. All sum-check arithmetic runs over K; witnesses are bits.

## Protocol skeleton (Construction 3 of the paper)

- Preprocess (KeyGen): parse+validate ELF; expand each RV64I instruction into ≥1
  virtual instructions; build ROM (bytecode table, rows indexed by micro-PC, padded
  to a power of two); commit to packed ROM columns via the PCS → `cm_ROM`; vk =
  {cm_ROM, ROM dims, program identity = SHA256(tag||cm_ROM||dims), machine params}.
- Prove: emulate T=2^n virtual cycles (pad by repeating halted state); build shared
  bit witness W (segments) + committed aux (one-hot address components, increments);
  G = mosaic of direct segments + aux; cm_G; then:
  1. Virtual Spartan over the two SIMD R1CS relations (bin over GF(2)-coefficients
     and fld over K-coefficients, same W, same q, lockstep outer sum-checks sharing
     the instance challenge, one batched inner sum-check) → one claim per segment at
     the common instance point rinst.
  2. BinaryTwist(registers, p=2) and BinaryTwist(RAM, p=1) discharge their segments'
     claims → claims on committed one-hots/increments (+ register-index claims for
     Shout; + one PCS Inc claim at a fresh verifier point feeding the store router).
  3. BinaryRouter(shifts) discharges the shift-output segment claim; BinaryRouter
     (sub-word stores) discharges the RAM increment claim at the fresh point.
  4. BinaryShout(bytecode, Val=ROM) discharges: decoded-instruction segment claims,
     register-index claims, shift-selector claims, store-width-selector claims →
     claims on committed fetch-address one-hot components AND claims on ROM columns
     proven against cm_ROM.
  5. Output tape: time-reversed BinaryTwist with public final memory = the claimed
     public output (verifier derives it from public.json) binds ECALL-3 writes;
     public input bound via x of the SIMD instances (identical across instances).
  6. MosaicPCS: lift every remaining component claim to G, batch to one claim,
     ring-switch to packed, one PCS evaluation argument against cm_G; the ROM claims
     get their own PCS evaluation argument against cm_ROM (preprocessing commitment).
- Verify: recompute the transcript, check every sum-check round message, evaluate
  public structures (base matrices, ROM?, eq, LT, routing tensors) itself, accept iff
  the PCS argument(s) verify. Everything hashes SHA-256.

## Claim ledger discipline

Every protocol message is a claim: {polynomial, point, value, producer, consumer}.
`mprove/src/ledger.rs` is the single registry; a debug mode replays the full graph.
No claim may be consumed without a producer; no produced claim left unconsumed.

## Soundness accounting (target 120 bits)

Every reduction's knowledge error is O(rounds·degree)/|K| with |K|=2^128; total
ε_stat ≈ (sum over reductions) ~ 60·c/2^128 — negligible. The dominant term is the
PCS proximity/argument soundness: pick (code, rate, queries) so total ≤ 2^-120 with
only proven bounds (distance of the chosen linear code; no proximity-gap conjecture;
RS only within unique-decoding radius if RS is used). Derivation lives in
`docs/SOUNDNESS.md` and handoff.md.

## Engineering rules

- std-only, no external crates; unsafe only behind reviewed module boundaries
  (intrinsics: pclmulqdq, sha2, sse/avx) with runtime detection and safe fallbacks.
- Every new behavior lands with an invariant/property test (no mocked tests; test
  against independent reimplementations or reference vectors).
- Commit after every step that builds: `git add <paths> && git commit`.
- Rust edition 2021; `#![deny(unsafe_op_in_unsafe_fn)]` in crates with unsafe.
- Parallelism: std::thread scoped threads, work-stealing via simple splitters; the
  prover must parallelize (32 cores available) but stay deterministic (proofs must
  not depend on thread scheduling).
- Trace lengths that must work end-to-end: 2^10 … 2^20 cycles; design headroom 2^22.

## Milestones

- M0 (h+4): mfield+mpoly+msumcheck+mhash with property tests; mvm emulator fully
  passes an RV64I conformance suite; ELF loader exact to the ABI above.
- M1 (h+12): mpcs (Ligerito commit/open) proven on random polys; Spartan SIMD
  reduction proven on toy R1CS; ring switching; guests compiled to RV64I ELFs.
- M2 (h+24): marith witness builder + dual structures for the full virtual ISA;
  BinaryTwist/Shout/Router protocol ledger agreed and implemented; end-to-end proof
  of fibonacci at 2^10 in one process (prove+verify round-trip).
- M3 (h+32): all 15 workloads at 2^12; CLIs exactly per manifest; soundness probes
  (flip/cross/wrong-output) rejected; scaling runs 2^12/2^14/2^20; first rc tag.
- M4 (h+48): performance hillclimb toward Table 2/3 metrics; handoff.md; final tag.
