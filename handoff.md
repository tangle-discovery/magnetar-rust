# MAGNETAR — handoff (C3 lineage, magnetar-rust-20261019f)

Clean-room Rust implementation of Magnetar (Setty, ePrint 2026/2423) from the
paper text and cited works. This handoff is the account the commission
demands: architecture, the four settlements (RV64I semantics covered, the
soundness derivation and bit level, succinctness and binding, the hash-only
Fiat–Shamir), the guest ABI per workload, how to rebuild and re-run
everything offline, the measured metrics, and — stated as plainly as we can —
what is real, what is disclosed-but-imperfect, and what remains.

## 1. What this release is

A self-contained Rust workspace (std only today; zero external crates,
vendored 12 crates on 2026-10-19 — §10 has the adopted/rejected ledger) with three
CLIs — `magnetar-preprocess`, `magnetar-prove`, `magnetar-verify` — over real
ELF64 RV64I guest programs. The verifier runs jailed, holding only a
155-byte verifying key. The shipped engine is **Construction 3**, the paper's
actual construction: Virtual Spartan over the dual SIMD R1CS → BinaryTwist
registers/RAM/tape (+ the tape-scan one-cell link) → TwistState →
BinaryRouter shift/store → BinaryShout → one MosaicPCS commitment over
Ligerito with ring switching, binding every segment/aux claim, with
cm_ROM/cm_RAM0 openings against the preprocess keys.
`magnetar.json` declares `security_bits: 120` from the landed ledger (§3.2).

Where the release train stands (checked against the Lab gate on
`magnetar-rust-20261019f/rc102`, 2026-10-19): build, manifest and preprocess
stages green; the first six public workloads proved and verified inside the
gate's 300 s per-prover budget; **lz4-decode (7th) exceeded 300 s and the
gate returned UNKNOWN**. The cause is measured and named (§7): an O(T²)
inner loop (`vs_at`) in the RAM argument — a prover-speed program is in
flight; nothing in this document's soundness claims depends on that fix
(it is byte-identical restructuring).

Two disclosures the reader must have up front (unchanged from the prior
lineage, still true):

1. **`--cycles` is a floor, not a ceiling**: the prover runs the guest to
   the halting power of two (or the requested budget if larger) and emits
   the proof for that T; post-halt trace rows repeat the halted snapshot
   per the ABI; the verifier accepts a proof whose T covers the requested
   floor. 13 of 15 guests halt inside a 4,096 budget; keccak-f1600
   (7,038 retired on plain RV64I; the plain-ISA arithmetic floor is ≈5,100,
   §5.2) and sha256-merkle-path (32,653; five SHA-256 compressions floor
   any unaccelerated ISA at ≈17k) are carried by the floor semantics with
   this disclosure.
2. **Guests are PLAIN RV64I** (operator ruling 2026-10-18, on the check
   dispute): every guest is built for plain rv64i with no extensions; each
   guest ELF is verified by disassembly to contain only base instructions;
   the prover AND the preprocessor REJECT any word outside RV64I instead
   of proving it. The earlier +Zbb experiment was withdrawn by that ruling.

## 2. Architecture and module seams

`mfield` (GF(2^128) tower + GF(2^256) Artin–Schreier step, F256 = the
challenge field; PCLMULQDQ runtime dispatch with a portable fallback) →
`mhash` (SHA-256/Keccak-f[1600], Merkle, the Fiat–Shamir transcript, one
domain-tag registry) → `mpoly` (multilinear utilities, F128/F256 families,
sparse matrices) → `msumcheck` (products-of-factors sum-check over F256) →
`mpcs` (MosaicPCS over Ligerito: mosaic batch, ring switch with the
selection identity, evaluation argument with pair-split folds, RS commit,
params envelope) → `mspartan` (Spartan/SIMD/Virtual Spartan over F256) →
`mmem`/`mvm`/`marith` (BinaryTwist/Shout/Router specifications, the RV64I
interpreter + virtual-instruction expansion, the witness layout registry
and the dual SIMD R1CS relations s1/s2) → `mprove` (protocol assembly, the
C3 engine + the retained audit engine, the three CLIs). Wire formats are
canonical, versioned, little-endian; F256 serializes as 32 B lo‖hi.
Profiling: `MAGNETAR_TIMING=1` prints per-stage wall times of prove_c3 and
sub-stages of the memory arguments to stderr.

## 3. The four settlements

### 3.1 RV64I semantics proven

Harvard architecture: public read-only instruction memory (PF_X segments),
separate byte-addressed mutable data memory; all 47 base RV64I instructions
STRICTLY; naturally aligned loads/stores; 4-byte-aligned fetch;
`sp=0xfffff000` at entry; ECALLs 1/2/3/93 exactly per the ABI; FENCE a
no-op; every retired instruction (incl. ECALL) costs one cycle; post-halt
trace rows repeat the halted snapshot. Virtual-instruction expansion
(docs/VIRTUAL-ISA.md): ALU/LOAD/STORE/LUI/AUIPC/JAL/JALR/branch rows,
static-routed shifts (SLLI/SRLI/SRAI + W forms), register shifts via
packed-select steps, the D4 tmp-cell convention (rd=0 writes land in cell
32; rs1/rs2 ports read it). BinaryRouter instances: shifts (21+n rounds,
deg 4) and sub-word stores (12+n rounds, deg 6) — wired into the C3
pipeline as STAGE 6/7 (RouterShift/RouterStore), ledger rows 9–10. The
JAL-link constraint gap found and fixed 2026-10-18 (the link value rides
the ROM imm constant through s2's out-mux — exact, ROM-authenticated);
disclosure history in docs/SOUNDNESS.md.

The prior engine (M1 execution audit, 8 Fiat–Shamir replayed cycles) is
retained only for `flags=0` keys and is NOT shippable: three executed
forgery classes against it (forged aligned load; forged initial register
file; forged entry pc) are what Construction 3 closes — registers/RAM/
tape/state are now BinaryTwist/Shout arguments bound to the single
MosaicPCS commitment, and the initial state, entry pc and output tape are
verifier-folded exactly.

### 3.2 Soundness the proof carries (target 120 bits; the derivation)

The D6 escalation: all Fiat–Shamir challenges and all sum-check arithmetic
over F256 = GF(2^256) (Artin–Schreier tower over the GF(2^128) field);
witness tables stay F128 and embed canonically. Every bound below uses
PROVEN results only — classical Schwartz–Zippel over F256, classical
Reed–Solomon unique-decoding distance, SHA-256 collision resistance —
NO proximity-gap conjecture, NO algebraic hash, NO curves, lattices, or
trusted setup anywhere.

Field rows (docs/SOUNDNESS.md "FLIP RECOMPUTE", from the LANDED wiring —
REGS_A=6/d=2, RAM_A=27/d=3, scan a=1/d=1, the tape cubes, router/state
rounds — at the worst envelope n=20, in units of 2^-256):

| Instance | Sum-checks | units of 2^-256 |
|---|---|---|
| TwistRegs I2×2+I3+I1×3 + ∆⋆ + nonempty/bitbind | 6×26×4, 552, 510 | ≤ 1,686 |
| TwistRam I2+I3+I1×2 + ∆⋆ + nonempty/bitbind | 940, 1,276 | ≤ 2,216 |
| TwistTape (11 cubes ≤ n+13, deg ≤4) | 11×33×4 | ≤ 1,452 |
| Tape-scan link + ∆⋆/nonempty/bitbind | 252, 336 | ≤ 588 |
| State tape + 33 exact unit claims | n×1 | 20 |
| RouterShift / RouterStore | 164 / 192 | 356 |
| BinaryShout (5 Φ point-instances) | (a_rom+n)×5 | ≤ 900 |
| Virtual Spartan outers/inner (r=34) | 3·34 etc. | ≤ 2^-250.4 |
| **Field-term total** | | **≤ ~6.3·2^10 ≈ 2^-243.4** |

The exact verifier-side folds (tape final-memory, state (halted, retired)
telescope, D1–D4, scan telescoping) carry NO error term. RAM0/ROM openings
ride the PCS rows against the preprocess keys.

PCS stack (docs/SOUNDNESS.md "D6 pcs confirmation", independent recompute):
MosaicPCS batch + ring switch + Ligerito evaluation argument at the worst
registry size ≤ 277/2^256 ≈ 2^-247.9; the field-size-INDEPENDENT row
(RS proximity/binding queries, (R+1)·4^-S + (R+1)·S·2^-128 at S=64, R≤1)
gives the CR-only framing 2^-120.99 ≈ the total; ROM framing ~2^-126.9.
FS multiplier (≤ N_ch ≲ 2^9 draws) multiplies only the field rows at the
2^256 scale (absorbed); QROM loss is the standard additive constant.

**Total for the C3 pipeline: ≤ 2^-120.98 (conservative CR-only framing).
`security_bits = 120` from the flip commit onward.** The packed PCS
geometry at T=2^20 sits inside the referee-tightened envelope (n=26 ≤ 33
at R≤2) after the layout-v2 slimming (registry total_cols 2^13).

### 3.3 Succinctness and binding

One MosaicPCS commitment (cm_G) and ONE Ligerito evaluation argument per
proof, binding every segment claim to cm_G through the mosaic batch, the
ring switch and the eval argument; cm_ROM/cm_RAM0 are preprocess
commitments in the 155 B key and opened per proof. The verifier never
sees the program: it re-derives every relation shape from (a_rom, log T)
and the vk's machine-config hash, and checks the proof against the key,
the public input, and the claimed public output. Measured (this run,
fib at T=2^12): proof 342,924 B, vk 155 B, verify 0.41 s whole-process;
audit-engine growth ratios for reference (1.07× proof per 4× T, verify
flat 2^12→2^20). C3's own verify scaling is NOT yet polylog — ~3.5× per
4× T at the last measurement (§8 item 2, fix in flight); the proof-size
growth check passes at the measured points.

### 3.4 Fiat–Shamir

SHA-256 only, across every layer: the C3 transcript (mhash::dom registry,
MAGNETAR-CHAL challenge construction; K and F256 draws read the same
digest state), Merkle openings, RS queries. Keccak-f[1600] is implemented
and tested (a guest workload) and available as the alternative hash;
nothing in the proving machinery uses it. No algebraic hash, no elliptic
curve, no lattice, no trusted setup, no conjectured proximity gap — every
bound above is classical/proven.

## 4. The current program (check-window fit)

The gate's budget (2026-10-19, rc102): 20 min total, 300 s per prover
call. Workloads 1–6 green; the binding constraints, in priority order:
(a) every public workload proves at 4,096 cycles in ≤ 300 s (lz4-decode is
the outlier at ~344 s — O(T²) `vs_at`, §7); (b) the verify-time probe
needs a proof at 2^20 cycles inside the same 300 s cap — today impossible
(the same quadratic is ~20 h at 2^20; ~38 min even after the fix without
parallelism) — so the fix is byte-identical restructuring + std::thread
parallelism across 32 cores; (c) C3 verify ≤ 8× growth from 2^12 to 2^20;
(d) rejection probes on all 15 guests (9 covered at the seed). Each item
is owned and in flight; this section is re-written at every release
candidate.

## 5. Guests, ABI, and the two hard floors

### 5.1 Workloads

All 15 Table-1 workloads are compiled from Rust sources in `guests/src/`
(`bash guests/build.sh`), byte-exact against the independent
expected-output spec in `guests/tests/workloads.rs` (built independently
of the guest sources), verified on the reference interpreter, the prover
interpreter, and the micro-executor. Fresh-ELF robustness was audited
(arbitrary PT_LOAD layouts, seeds; knowledge page
`core/guest-coverage.md`); a fresh-hidden-ELF rehearsal is re-running this
cycle.

### 5.2 The two hard floors (why the floor semantics exists)

keccak-f1600: one Keccak-f[1600] permutation costs ≥ 213 ops/round on
strict RV64I (theta 65, rho 72 — no one-op rotate in base, and rotation
cannot commute past chi's AND — chi 75, iota 1) ⇒ ≥ ~5,100 retired
including I/O. sha256-merkle-path: five SHA-256 compressions ⇒ ≥ ~17,000
under ANY instruction set. Full derivations: knowledge pages
`guests/keccak-asm-findings.md` and `core/rc3-keccak-4096-blocker.md`.

## 6. Rebuild and re-run, offline

```
cargo build --release --offline --locked   # std only; no network, nothing vendored
bash scripts/selfcheck.sh                  # offline build, jail-verify, tamper,
                                           # cross-key, growth, verify-time probes
bash guests/build.sh                       # rebuilds all 15 guests + workload tests
bash scripts/bench.sh --tag <name> --cycles "4096 1048576"   # per-workload metrics
cargo test --release --offline --locked    # whole workspace (424 tests at the seed)
MAGNETAR_TIMING=1 target/release/magnetar-prove ...          # per-stage wall times
```

## 7. Measured (Lab host: AMD Ryzen AI Max+ 395, 32 cores, 127 GiB — not the
paper's M4 Max; indicative, not accusatory)

- fib @ --cycles 4096: preprocess 0.13 s, prove 34.1 s, verify 0.41 s,
  proof 342,924 B, vk 155 B. Six workloads at this scale proved inside the
  gate's 300 s; lz4-decode exceeded it (~344 s prior measurement).
- Prove stage profile (MAGNETAR_TIMING, fib T=2^12): twist_ram 21.2 s —
  of which the sparse_kv/vs_at i1i2i3 block is 17.8 s — tape 2.3–4.1 s,
  prove_vs 1.7–2.7 s, twist_regs 1.76 s, shift 1.9–2.2 s, store 0.16 s,
  shout 0.12–0.34 s, scan 0.15 s, PCS 0.6–0.8 s, openings ~0.01 s.
  ROOT CAUSE named: `vs_at()` in memwire.rs is O(j) per call (rescans all
  writes < j); the k-rounds call it per (round, sample point, row) ⇒
  O(a²·T²). At a=27 (RAM), T=2^12 that is ~1.2·10^10 ops; at T=2^20 it is
  ~20 h. The fix (prefix-scan restructure; XOR-sum order-independence
  makes it byte-identical) is in flight.
- Parallelism today: prove uses only ~1.4× of 32 cores (user 47 s / real
  34 s) — the sum-check round loops, table builds and Merkle/RS layers
  parallelize; that work is in flight.
- Prior-lineage audit engine (for context, NOT shipped): 2^20 padded
  traces proved in ~0.7 s (1.4 M cycles/s), proofs 15 KiB, verify 1–2 ms.
- Paper Table 2/3 targets: 7.2–8.7 M cycles/s prove (opt: 9.5–12.8),
  ~599 KiB proofs, 11–13 ms verify, ~6 GiB RSS at 2^22. We are far below
  on rate today (§4 program, §8 item 3); proof size and vk are already in
  the paper's shape; verify-time scaling must reach polylog.

## 8. What remains, honestly

1. Check-window fit (§4): the vs_at quadratic fix, thread parallelism,
   the 2^20 prove ≤ 300 s, lz4-decode ≤ 300 s. Owned, in flight.
2. C3 verify scaling to ≤ 8× per 256× T (today ~3.5× per 4× T): the
   per-T terms in the verify path (relation build/fold). In flight.
3. Metrics at 2^20–2^22 against Tables 2/3 with the committed benchmark
   (bench.sh): after (1); then the hillclimb (proof size, rate,
   parallelism, RSS; the paper's opt numbers) per the requester's brief.
4. Library adoption (§10): measure mature crates against ours; vendor
   what wins; keep the offline build green and proofs byte-identical.
5. aarch64: x86_64 has the PCLMULQDQ path; aarch64 currently falls to
   the portable path (§10 audit in flight); NEON/PMULL is the fix.

## 9. Layout registry v2 (landed earlier lineage)

Registry v2 packs segments at true widths (pinned stage-consumed segments
keep whole pow2 subcubes; alu/flags/lowbits decompose exactly), so
total_cols is 8,192 (2^13) for every a_rom, zero constraint-semantic
change. Measured 4.6× on prove_vs at T=128; packed PCS at T=2^20 sits at
n=26 ≤ 33 inside the referee-tightened envelope. Full record: knowledge
page `vm/layout-slimming.md`.

## 10. Library choices (program in flight, fills before the next freeze)

Directive (2026-10-19): reuse mature, audited, licence-compatible crates,
vendored for the offline build; our code stays only where it beats the
library we measured it against. Baseline: the workspace is std-only by
construction (zero registry deps, offline locked build green from a fresh
CARGO_HOME). The evaluation (binius / gf128 for the tower fields; sha2 /
sha3 for hashing; RS/additive-FFT candidates; rayon; criterion — measured
against ours, licence-checked, adopted only on ≥1.3× wins or audit-value
parity, proofs byte-identical, fresh-CARGO_HOME offline build re-proven)
lands in `docs/library-choices.md` and is summarized here before the run's
freeze (2026-10-21 16:12Z).

**LANDED (2026-10-19, library/vendor lead; commits eef9a69 + 7013617 on
runs/magnetar-rust-20261019f/supervised-manager-7781414b7a85; full detail +
reproduction in the Knowledge page
`pages/magnetar-rust/core/library-choices.md`).** The workspace is no longer
std-only: 12 vendored crates, 9.1 MB, offline fresh-CARGO_HOME locked build
re-proven green.

Adopted (each behind the UNCHANGED module API — wrap, not rewrite; proof
bytes re-verified identical, sha256 of the fibonacci-4096 proof/vk/public all
match the pre-adoption baseline):

- **sha2 0.10.9** (RustCrypto, MIT OR Apache-2.0) backs `mhash::sha256` /
  `Sha256`. Measured 1.45x one-shot (2175 vs 1503 MiB/s) and 1.48x on the
  4-KiB Merkle-chunk pattern (1989 vs 1340) — the prover hot path. Pure-Rust
  SHA-NI, runtime-detected, no C toolchain. Portable reference + KAT tests
  retained in-module as cross-checks.
- **tiny-keccak 2.0.2** (CC0-1.0, zero deps, 261M downloads; feature
  "keccak") backs `keccak_f1600`: 1.16x raw permutation, bit-identical state
  (2e6-chained-permutation test added). Audit value at parity-plus; Keccak is
  dormant in the protocol today.
- **mfield CLMUL kernel rewrite (technique port, no new dep)**: Karatsuba
  (3 PCLMULQDQ, was 4) + 0x87 fold kept in the xmm domain, re-derived for the
  packing basis (LSB-first; NOT polyval's reflected convention — measured
  basis probe rejects both LE/BE readings of polyval output). Dependent-chain
  mul 72.3 -> 135.3 M/s (1.87x, now ABOVE polyval's 115M); F256::mul
  21.6 -> 29.0 M/s (1.34x) free. Bit-identical (edges + 5000 randoms vs the
  portable reference; mfield 27/27).

Rejected (measured or verified, see the page for links): **gf128** — does not
exist on crates.io (0 search results; RustCrypto/universal-hashes hosts only
ghash/poly1305/polyval); **binius** — every binius-* crate is a 3-line
reserved placeholder, not installable, and its tower basis would break
byte-identity anyway; **polyval/ghash** — fastest public clmul mul but the
GHASH-reflected element convention is basis-incompatible (technique ported
instead, above); **hekate-math 0.12.1** — Verus-verified F(2^256) tower,
Apache-2.0, the strongest find, but its x86_64 kernels are the software path
(native PCLMULQDQ on the roadmap) so it cannot win on our host; tower rooted
at the AES field differs from ours; **additive-fft-reed-solomon** — GF(2^8/
2^16) only; **butterfly-fft** — 112 downloads, too young; **rayon** —
warm-pool parity vs our deterministic par_for (16.1 vs 15.1 ms) and 1.5x
slower via par_chunks, no win to trade for the crossbeam stack; **criterion**
— dev-only weight the jailed offline build should not carry; **Merkle /
multilinear / RS+additive-FFT over GF(2^128/2^256)** — no mature crate
exists (honest rejection-by-absence; storage-world RS crates are GF(2^8)).

aarch64 (static audit; rustup's CDN is blocked here so no cross-compile
proof): every accelerated path is x86_64-cfg'd with a compiling portable
fallback — the workspace should build for aarch64 as-is, but the fallback
costs 16.8x on field mul (127.7 vs 7.6 ns measured on the same scalar code)
and SHA-256 falls to the sha2 soft path. Cheapest fast path: (1) PMULL
mirror of the new CLMUL kernel (vmull_p64, stable, runtime "aes" detection);
(2) our own ARMv8 SHA2-intrinsics module behind the same mhash dispatch
(the sha2 crate's aarch64 NEON module needs its `asm` feature, which drags
sha2-asm/cc on all targets); (3) hekate-math if a dependency-flavored
aarch64 push happens later.
