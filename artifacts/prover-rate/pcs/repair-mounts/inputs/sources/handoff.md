# MAGNETAR — handoff (C3 lineage; continuation run magnetar-rust-20261021c @ rc125)

Clean-room Rust implementation of Magnetar (Setty, ePrint 2026/2423) from the
paper text and cited works. This handoff is the account the commission
demands: architecture, the four settlements (RV64I semantics covered, the
soundness derivation and bit level, succinctness and binding, the hash-only
Fiat–Shamir), the guest ABI per workload, how to rebuild and re-run
everything offline, the measured metrics, and — stated as plainly as we can —
what is real, what is disclosed-but-imperfect, and what remains.

## 0. Continuation run magnetar-rust-20261021c — what changed (rc115..rc125, 2026-10-22/23)

This run continues the 20261021a lineage at rc114. §1–§10 below remain
accurate for the inherited base; this section is the continuation account.

**The disclosed hidden crash, root-caused and fixed (rc115, 3a277f0).**
Ruler v6.1 disclosed the hidden stage-6 failure as OUR prover aborting
(exit 134, `PubTab::Small is O(2^vars)`) at size class 2^14, draw 3. Root
cause: the tape stage's `want` table is `[q < out_len]` over
lq = log2(next_pow2(out_len)) vars; every committed guest emitted ≤ 40 B, so
a legal hidden draw emitting > 4096 B pushed lq past the 12-var cap — the
OUTPUT-LENGTH axis had never been varied by any battery. Fix:
`PubTab::LessThan` (O(lq²) closed form, MLE-pinned at 7 bound edge cases) +
the quadratic dense WPJ table replaced by a sparse support. Regression
guests `tape-flood{,-16k,-64k}`. Full account: `work/output-length-crash-fix.md`.

**The output-length ceiling CLOSED (rc123, the EQM redesign).** The mosaic G
block for the WPJ one-hot spanned 2^(log_t+3+lq) BITS (64 KiB@2^18 OOMed).
The bit-sliced EQM routing replaces it: lq EQM_k(u,j,qt) components (G grows
lq·2^(log_t+4) bits — polylog in out_len), S2n/S3n/S4b keep every binding
the old sum-checks carried, and a PAIR-CLOSED SPARSE DRIVER (new theorem: a
driver hint must be pair-closed — mixed-zero pairs contribute nonzero bound
products at interior points even though the product vanishes at both boolean
points; fixed by q-first cube order so the router fibers pair correctly at
every round) makes it 5-8× FASTER than the old design. Measured: 5000B@2^14
prove 27 s (was 2m10s); 16384B@2^16 162 s (was 13m34s); **65536B@2^18 GREEN:
456 s, proof 1,015,292 B, verify <1 s** (OOM on every earlier tag). Gates:
tests 498/498, selfcheck 14/14, wide battery 173/173, byteid signature clean
(proof bytes move at exactly the 17 tape-carrying guests; every vk/public
byte-identical); SOUNDNESS ledger rows landed ledger-first (field total
7218→8877 units of 2^-256 ≈ 2^-243.0 — the 2^-120.36 verdict unchanged).
gaps.json: the tape-output-length-ceiling gap is REMOVED; **no declared gap
remains on any required claim.** Driver design + post-mortems:
`work/eqm-driver-consolidation-s6.md`.

**Performance wave (byte-identical, rc118–rc125).** memscale diets #1–#9:
lazy byte-factor binds, streamed ringswitch rounds, parallel encode wave,
parallel-leaf RS eval, the glibc M_MMAP_THRESHOLD pin (the RSS-churn
ratchet), the bit-packed W bit-matrix (the byte-per-bit trace no longer
exists), the streaming-z cap fix (the e21 `BadShape`), malloc_trim at stage
boundaries, and bit-packed aux tables. **The fibonacci-scale true-trace
ladder: 2^18 261 s/4.14 GiB → 2^19 646 s/8.14 GiB → 2^20 2,821 s/10.20 GiB
(re-baselined; first green 3,454 s/11.8 GiB) → 2^21 GREEN 2,341 s/
13.98 GiB / 1,013,796 B** (retired 1,465,017; proof +5.9% over 2^20 — the
polylog signature; memrotate 2^20 3,419 s/13.8 GiB). Verify diets #1–#3
(interval-merge mosaic layout — the O(T) layout scan; fused-coset
lag_level_sum — no 2^k tables; the xmm-domain GF(2^128) mul kernel, 7
PCLMULQDQs, bit-pinned): **e20 verify 6.3–10 s → ~1.1 s**; manifest-scale
gate verify 50–57 ms → 33.9 ms.

**The v6-mirror battery (committed: scripts/v6-battery.sh +
benches/v6/v6-20261022T030810Z).** Per class 2^12..2^20, real-trace shapes
(ALU / load-store / branchy, retired-count bucket asserted per fresh input)
+ OUTPUT-HEAVY draws: the disclosed crash class green at 2^12 (2,872 B) and
2^14 (8,200 B: 141.8 s, 6.9 GiB); true-trace 2^20 green ×2 shapes; the
verify-growth reading that spawned the verify wave. Results page:
`benches/v6-battery.md`.

**Release train:** rc115 (crash fix) → rc116 (withheld: gaps.json schema —
claims lists must name play claim ids) → rc117 (fix) → rc118 (diet #4) →
rc119 (battery) → rc120 (verify diets 1-2) → rc121 (RSS pin) → rc122 (mul
kernel) → rc123 (EQM; gap closed) → rc124 (diets #6-#8) → rc125 (diet #9 +
the 2^21 row). Public stages 15/15 at every gate. The hidden stage-6
verdict has not been DELIVERED on any tag of this run (the real-trace
battery appears to exceed its reporting window); rc123+ are the tags with
zero declared required-claim gaps.

**Operator halt (2026-10-22T22:42Z).** The storage-owner stopped all
builds/tests/proves on this host (acknowledged and executed by root and the
one live seat; source, artifacts, scratch preserved). The 2^22 rung and the
keccak/stream-copy 2^21 shapes are therefore UNMEASURED, not blocked-by-
design: the committed resume point (s15's DIET#10, uncompiled final fix +
the DIET#11-13 plan with projections) is recorded in
`work/scale-memory-s15`.

## 1. What this release is

A self-contained Rust workspace (the sha2 crate vendored; everything else
std — §10) with three CLIs — `magnetar-preprocess`, `magnetar-prove`,
`magnetar-verify` — over real ELF64 RV64I guest programs. The verifier runs
jailed, holding only a 155-byte verifying key. The shipped engine is
**Construction 3**, the paper's actual construction: Virtual Spartan over
the dual SIMD R1CS → BinaryTwist registers/RAM/tape (+ the tape-scan
one-cell link) → TwistState → BinaryRouter shift/store → BinaryShout → one
MosaicPCS commitment over Ligerito with ring switching, binding every
segment/aux claim, with cm_ROM/cm_RAM0 openings against the preprocess keys.
`magnetar.json` declares `security_bits: 120` from the landed ledger (§3.2).

Two disclosures the reader must have up front (unchanged, still true):

1. **`--cycles` is a floor, not a ceiling**: the prover runs the guest to
   the halting power of two (or the requested budget if larger) and emits
   the proof for that T; post-halt trace rows repeat the halted snapshot
   per the ABI; the verifier accepts a proof whose T covers the requested
   floor. 13 of 15 guests halt inside a 4,096 budget; keccak-f1600
   (7,038 retired; the plain-ISA floor ≈5,100) and sha256-merkle-path
   (32,653; five SHA-256 compressions floor ≈17k) are carried by the floor
   semantics with this disclosure.
2. **Guests are PLAIN RV64I** (operator ruling 2026-10-18): built for plain
   rv64i, verified by disassembly; the prover AND preprocessor REJECT any
   word outside RV64I (PAD/HALT rows are clean decode faults).

## 2. Architecture and module seams

`mfield` (GF(2^128) tower + GF(2^256) Artin–Schreier step, F256 = the
challenge field; PCLMULQDQ runtime dispatch with the xmm-domain mul kernel;
aarch64 PMULL backend) → `mhash` (SHA-256/Keccak-f[1600], Merkle, the
Fiat–Shamir transcript, one domain-tag registry) → `mpoly` (multilinear
utilities, F128/F256 families, sparse matrices) → `msumcheck`
(products-of-factors sum-check over F256; the compact engine with
sparse/lazy pair-closed drivers, MAX_PRODUCT_FACTORS=40 dynamic-degree
products) → `mpcs` (MosaicPCS over Ligerito: mosaic batch, ring switch,
evaluation argument, streaming+wave RS commit, params envelope) →
`mspartan` (Spartan/SIMD/Virtual Spartan over F256) → `mmem`/`mvm`/`marith`
(BinaryTwist/Shout/Router specifications, the RV64I interpreter +
virtual-instruction expansion, the witness layout registry, the dual SIMD
R1CS relations s1/s2) → `mprove` (the C3 engine + the CLIs). Wire formats
canonical, versioned, little-endian.

## 3. The four settlements

### 3.1 RV64I semantics proven

Harvard architecture: public read-only instruction memory (PF_X segments),
separate byte-addressed mutable data memory; all 47 base RV64I instructions
STRICTLY; naturally aligned loads/stores; 4-byte-aligned fetch;
`sp=0xfffff000` at entry; ECALLs 1/2/3/93 exactly per the ABI; FENCE a
no-op; every retired instruction (incl. ECALL) costs one cycle; post-halt
trace rows repeat the halted snapshot. Virtual-instruction expansion
(docs/VIRTUAL-ISA.md): ALU/LOAD/STORE/LUI/AUIPC/JAL/JALR/branch rows,
static-routed shifts (SLLI/SRLI/SRAI + W forms; four router kinds incl.
the SRLW class fixed 2026-10-20), register shifts via packed-select steps,
the D4 tmp-cell convention. BinaryRouter instances: shifts (21+n rounds,
deg 4) and sub-word stores (12+n rounds, deg 6). Historical correctness
fixes, all regression-gated: the JAL-link gap (2026-10-18), SLTI negative
immediate, PASS-row taken bits, budget-edge halt, a_rom=15 layout search.
The entry PC, initial registers and RAM0 are bound by the vk + M0/exact
verifier folds (regression `forged_entry_rejected`); the output tape is
bound by the tape argument — since rc123 the bit-sliced EQM routing
(polylog in the output length, verified green to 64 KiB outputs at 2^18).

### 3.2 Soundness the proof carries (target 120 bits; the derivation)

The D6 escalation: all Fiat–Shamir challenges and all sum-check arithmetic
over F256 = GF(2^256) (Artin–Schreier tower over the GF(2^128) field);
witness tables stay F128 and embed canonically. Every bound below uses
PROVEN results only — classical Schwartz–Zippel over F256, classical
Reed–Solomon unique-decoding distance, SHA-256 collision resistance —
NO proximity-gap conjecture, NO algebraic hash, NO curves, lattices, or
trusted setup anywhere.

Field rows (docs/SOUNDNESS.md, from the landed wiring; units of 2^-256):
TwistRegs ≤ 1,686; TwistRam ≤ 2,216; TwistTape ≤ 1,452 (the EQM re-price
takes the field total 7,218 → 8,877 ≈ 2^-243.0); tape-scan link ≤ 588;
state/router/shout rows unchanged; Virtual Spartan ≤ 2^-250.4. The exact
verifier-side folds carry NO error term; RAM0/ROM openings ride the PCS rows.

PCS stack: RS proximity at the paper §6.1 unique-decoding bound, per-query
error (1+ρ)/2; LANDED parameters rate ρ = 1/8, S = 149 queries per level ⟹
123.68 provable bits per level; 10-level union 200.9·2^-128 = 2^-120.36 at
the n ≤ 36 envelope corner (deployed worst 2^-120.70). Merkle binding in
the declared ROM/QROM framing ≤ 2^-240.9 (digest-equation union, exact).

**Total ≤ 2^-120.36 at the envelope corner — `security_bits = 120`,
provable from the declared parameters; the verifier derives the bound from
the vk and rejects <120.**

### 3.3 Succinctness and binding

One MosaicPCS commitment (cm_G) and ONE Ligerito evaluation argument per
proof; cm_ROM/cm_RAM0 are preprocess commitments in the 155 B key, opened
per proof. The verifier never sees the program: it re-derives every
relation shape from (a_rom, log T) and the vk's machine-config hash.
Measured: proofs 432–1,015 KiB across workloads and tapes; vk 155 B; proof
growth +2–7% per trace doubling and POLYLOG in output length since the EQM
redesign (64 KiB output proof 1,015,292 B at 2^18). Verify 33.9 ms at
manifest scale; ~1.1 s at true-trace 2^20 (was 6.3–10 s before the diets).

### 3.4 Fiat–Shamir

SHA-256 only, across every layer: the C3 transcript (mhash::dom registry,
MAGNETAR-CHAL challenge construction), Merkle openings, RS queries.
Keccak-f[1600] is implemented and tested (a guest workload); nothing in the
proving machinery uses it. No algebraic hash, no elliptic curve, no
lattice, no trusted setup, no conjectured proximity gap — every bound above
is classical/proven.

## 4. Check-window fit (measured green)

20 min total, 300 s per prover call, every workload at `--cycles 4096`,
verifier jailed. Measured: full offline build ~2 min; 15 workloads' prove
total 91.2 s (rc102; faster since); verify 26–131 ms (33.9–42 ms class at
recent gates); peak prove RSS ≤ 2.9 GiB at manifest scale. The fresh-ELF
probes are battery-covered (wide 173/173 incl. the output-heavy axis and
the committed tape-flood ELFs).

## 5. Guests, ABI, and the two hard floors

All 15 Table-1 workloads from Rust sources (`bash guests/build.sh`),
byte-exact against the independent expected-output spec in
`guests/tests/workloads.rs` (built independently of the guest sources).
Regression guests: tape-flood 5K/16K/64K (the output-length axis, gated
every battery pass), 171+ wide fuzz ELFs, fresh-ELF batteries. Hard floors:
keccak-f1600 ≥ ~5,100 retired on strict RV64I (theta 65, rho 72, chi 75,
iota 1 per round — no one-op rotate in base); sha256-merkle-path ≥ ~17,000
(five SHA-256 compressions) — both carried by the floor semantics with the
§1 disclosure.

## 6. Rebuild and re-run, offline

```
cargo build --release --offline --locked   # vendored sha2 + std; no network
bash scripts/selfcheck.sh                  # offline build, jail-verify, tamper,
                                           # cross-key, growth, verify-time probes
bash guests/build.sh                       # 15 guests + workload tests
bash scripts/v6-battery.sh [--smoke]       # the ruler-v6-mirror battery
bash scripts/bench.sh --tag T --cycles "4096 1048576"        # per-workload
bash scripts/bench-scale2.sh --tag T --guests fibonacci-scale --points 22   # scale ladder
cargo test --release --offline --locked --no-fail-fast       # 498+ tests
MAGNETAR_TIMING=1 ...                      # per-stage walls
```

## 7. Measured (indicative; AMD Ryzen AI Max+ 395, 24 cores, per-seat 16 GiB cgroups; not the paper's M4 Max)

At `--cycles 4096` (rc102 rows; verify now ~34-42 ms class; proofs moved only
at rc123's protocol change for exactly the 17 tape-carrying guests):

| workload | log2T | prove s | verify ms | proof B | RSS GiB |
|---|---|---|---|---|---|
| fibonacci | 2^8 | 0.91 | 38 | 492,796 | 0.09 |
| hot-cell-increment | 2^5 | 0.30 | 26 | 432,124 | 0.04 |
| stream-copy | 2^6 | 0.40 | 28 | 460,740 | 0.06 |
| pointer-chase | 2^8 | 0.70 | 26 | 492,796 | 0.09 |
| binary-search | 2^6 | 0.40 | 27 | 479,532 | 0.06 |
| radix-sort-u64 | 2^7 | 0.55 | 26 | 497,828 | 0.07 |
| lz4-decode | 2^9 | 1.72 | 32 | 572,180 | 0.13 |
| varint-decode | 2^10 | 2.11 | 34 | 588,964 | 0.18 |
| sha256 | 2^12 | 8.70 | 40 | 848,616 | 0.71 |
| keccak-f1600 | 2^13 | 18.02 | 49 | 888,204 | 1.30 |
| sha256-merkle-path | 2^15 | 43.46 | 131 | 929,040 | 2.90 |
| erc20-transfer | 2^7 | 0.91 | 26 | 499,340 | 0.08 |
| erc20-transfer-from | 2^7 | 1.01 | 29 | 540,124 | 0.06 |
| erc20-mixed-block | 2^10 | 2.52 | 32 | 591,232 | 0.19 |
| evm-erc20-transfer | 2^12 | 9.53 | 40 | 1,043,136 | 0.67 |

Scale ladder (fibonacci-scale, true traces): 2^18 261 s/4.14 GiB/823,076 B;
2^19 646 s/8.14 GiB/916,148 B; 2^20 2,821 s/10.20 GiB/956,804 B; **2^21
GREEN 2,341 s/13.98 GiB/1,013,796 B** (memrotate 2^20 3,419 s/13.8 GiB;
sha256-scale 2^18 green). Output-length axis (rc123, EQM): 5K@2^14 27 s;
16K@2^16 162 s; 64K@2^18 456 s/1,015,292 B. Verify: e20 ~1.1 s (was
6.3–10 s). Paper Table 2/3 at 2^22 on 12 M4-Max cores: 7.2–8.7 M cycles/s,
~599 KiB proofs, 11–13 ms verify, ~6 GiB RSS — our proving rate
(~0.5 M cycles/s at 2^21), verify (~1.1 s at 2^20) and the 2^22 rung
(unmeasured at the halt) remain the open hillclimb; proof sizes stand at
0.7–1.7× the bar with the polylog signature in both T and output length.

## 8. What remains, honestly

1. The hidden stage-6 verdicts on rc123–rc125 — the decisive tags (zero
   declared required-claim gaps; the disclosed crash class closed and
   generalized to 64 KiB). Public stages 15/15 at every gate rc115..rc125.
2. `paper-scale-prover-memory` (declared): the 2^22 rung and the
   keccak/stream-copy 2^21 shapes are UNMEASURED at the operator's host
   halt (not blocked by design; the committed resume point with diet
   projections is in `work/scale-memory-s15`).
3. `cr-only-merkle-framing` (declared, non-required, anchor proposed): the
   framing question for the outside soundness reviewer.
4. The vs:outer dispute (clause reading only; vs:outer itself fixed at
   84.9 s → 4.48 s, 1.92×/doubling) awaits the referee.
5. aarch64: the FEAT_PMULL backend landed, portable-mirror-pinned and
   cross-compile-checked (scripts/aarch64-pmull-crosscheck.sh); NOT
   validated on silicon (no aarch64 host/target offline). The aarch64-gated
   unit tests in intrinsics.rs cover it on first `cargo test` on hardware.
6. The M1 audit engine remains in-tree for `flags=0` keys only; its forgery
   classes are documented and closed by C3 (§3.1).

## 9. Layout registry v2

Registry v2 packs segments at true widths (total_cols 2^13 for every
a_rom); the packed PCS at T=2^20 sits at n=26 ≤ 36 inside the extended
envelope. Full record: knowledge page `vm/layout-slimming.md`.

## 10. Library choices (2026-10-20 program; full table in docs/library-choices.md)

- **ADOPTED: sha2 0.11.1** (RustCrypto, MIT/Apache-2.0, RUSTSEC-clean):
  1.53×/1.43× measured wins, vendored (sha2, digest, crypto-common,
  block-buffer, hybrid-array, typenum, cfg-if, cpufeatures, libc), digests
  and proofs unchanged.
- **KEPT (measured, we win or parity with no audit edge):** F128 mul (2.2×
  vs polyval's comparable path; polyval's PCLMUL win is a fixed-H UHF
  primitive, not drop-in), F256 tower (binius crates.io empty/archived,
  different basis), Merkle (no maintained audited candidate), additive
  FFT/RS (basis/domain-specific), Keccak (crate 1.27× on the permutation —
  under the bar, not on the host hot path), parallelism (rayon 2.7× only at
  2^12-size dispatches; parity at engine sizes — a std-only pool is the
  cheap equivalent), criterion (rejected: ~30-crate tree), merlin
  (incompatible transcript), gf128 (does not exist).
  Bench harness: benches/libbench (dev-only, detached, offline).
