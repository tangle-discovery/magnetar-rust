# Magnetar Rust — recovery checkpoint, 2026-10-28

The current run is **not SOLVED**. The fixed Lab check rejected rc1 (`3572a8b`) because `rv64i-harvard` remains open. This recovery retains all required gaps and does no speed tuning while they remain open.

The root recovered and independently checked three worker repairs on candidate `23c5e3b`: executable PT_LOAD bytes now initialize the separate data image; the default TwistRam port carries cell zero's actual value; the prover and key-only verifier enforce the retired RV64I instruction ceiling separately from virtual padding; and the Twist decoder rejects noncanonical option tags and claim ordering. The instruction-image wrong-output regression now agrees with the independent reference and verifies honestly. Seven directed memory scenarios pass honest proofs and sampled corruption, output and cross-key rejection. Three cycle scenarios pass all 27 boundary/rejection checks. The canonical gate improves from 7/12 to 12/12; five inherited accepted encodings were independently reproduced. These encoding observations alone do not establish a false execution. The full release-mode offline workspace suite passes: 534 tests, zero failures, two inherited ignored tests. The development CLI self-check passes14/14; its flag-only scaling probe is not evidence of real-trace growth.

This correctness repair has a measured byte cost. Same Fibonacci ELF, seed bytes `00..1f`, budget 4096, actual 108 retired instructions and 128 padded virtual rows: baseline `94d1d9e` produces **462,064 B**, candidate **655,600 B**, a **193,536 B increase**. Every non-Mosaic section has exactly the same byte length; the Mosaic container grows from261,576 to455,112 B. Disjoint accounting attributes the complete increase to RAM0:19,404 to212,940 B; G stays212,972 B and ROM stays29,196 B. This is a combined correctness comparison, not an isolated delta per patch, a paper-scale row or a speed improvement. The key remains 155 B. Full disjoint accounting, binary hashes, inputs and command receipts are retained locally at `review/artifacts/{baseline,candidate}-canonical/`, pending Knowledge publication.

Required regimes remain open: runtime addresses separated by 1 GiB still alias in the 27-bit word-address model and are refused; nonzero initialized data or executable bytes at/above `0x10000000` exceed the dense RAM0 window and are refused; exact external-engine comparisons remain incomplete; the reported e15 accepted mutation still lacks its original artifact pair for independent reproduction. Correct ceiling enforcement also exposes the already-declared Keccak and SHA256-Merkle guest cycle-fit shortfalls. The focused instruction-image case is repaired, but full initialization coverage is not claimed.

Recovery changed the environment. Current native checks run on **Intel Core i7-8700**, eight online logical CPUs, cgroup quota eight CPUs, memory limit 16 GiB, Rust **1.99.1** restored to home-scoped caches. Prior EPYC/Beelink/GTR/M4 numbers remain separate. An unchanged94d1d9e2^20 baseline prove now completes:912812B proof,2690.329CPU-s,6182812KiB peak RSS; independent output and separate verification agree. Native stages show Virtual Spartan239.399s, tape143.177s and PCS100.371s. The wrapper wall637.047s includes observer drain and concurrent early tests; it is not exact native elapsed. Two short-stage RSS rows are missing, so the independent data audit rejects complete coverage. A calibrated capture fix and rerun are in progress. The2^22 row remains UNKNOWN; no paper-rate gain is claimed. The release profile remains `opt-level=3`; the inherited 1.92x/doubling and ~1000x diagnosis still require matched workload measurements.

Fleet state is currently **unverified**: the last events name s0/s2/s4 running, proof-size lead s1 down with retained-execution reconciliation required, and guest-feasibility s5 timed out before execution. The replacement harness exposes no Runtime coordination, maintained box-admission or Knowledge tools, so these actor events cannot be promoted into a live-box count and no duplicate replacement was created. The earlier 14-box statement below is historical. Local recovery notes and the reordered plan are staged in `/home/agent/review/`; they have not been recorded to Knowledge. Resume retained workers through their existing Runtime keys once coordination is restored.

The wide query-sampler corner is repaired using the sampler portion of tensor worker `dd98b8c`, preserving existing primitive interfaces and every historical representable query transcript. The new envelope probe first reproduces the panic, then passes every admitted schedule through n36; the legacy query/challenge parity probe passes. PCS validation passes124 tests with one inherited ignore, plus all three Mosaic end-to-end tests. The real canonical CLI gate remains12/12 and its655600B proof and155B key are byte-identical before/after this sampler fix (zero byte delta). Full n35/n36 proofs were not allocated on this16GiB host; query-domain coverage is not a memory-scale performance claim. Parameters and the full soundness ledger are unchanged.

The external profiler originally rewrote its complete sample history on every marker, delaying short tail boundaries past process exit. It now appends each interval once, writes the complete event array at completion, and uses an independent wait4 reaper thread to measure native process elapsed separately from observer drain. A real proof calibration passes the independent data audit, and a degraded report with missing CPU is rejected. This repairs the instrument, not the prover. The first2^20 report retains its original rejection and uncertainty. Full local evidence is in review/profile-2p20.md, pending Knowledge recording; the Runtime/Knowledge capability blocker remains.

## Earlier checkpoint and inherited account

# Magnetar Rust — 20261028a initial checkpoint

The inherited Rust engine builds offline and passes the development self-check, but this run is **not SOLVED**. It starts from main `9a945f651e3b2f2e1b1e78901c497ea10b9872e5` (the later 22a rc14 record). The mounted rc125 handoff and 22a rc3/rc4 numbers describe earlier sources; they are retained as historical evidence, not new measurements. The inherited CHECK.md reports rc13 public 15/15 and a passed-but-held hidden check. The current commission's complete claim settlement has not passed.

## Current evidence and blockers

The exact manifest build `cargo build --release --offline --locked` passed on the root Tangle sandbox with Rust 1.99.1. The root's `scripts/selfcheck.sh` passed 14/14, including a 155-byte key, jailed honest verification, 17 sampled byte flips, wrong output and wrong key rejection. Its 1.0x proof-size result is a flag-only probe and does not establish real-trace scaling. The existing RV64I workload scenarios passed for all 15 guests and five seeds per guest. These own reference models are not a substitute for the exact named external engines.

The new `scripts/references/check_hash_guests.py --prove --out <directory>` passed five actual preprocess/prove/verify scenarios: a NIST CAVP SHA-256 256-bit-message response, the Keccak creators' full 200-byte zero-permutation answer, and three SHA-256 Merkle paths compared with platform hashlib anchored to that NIST response. The fixture names its original URLs, hashes and vector scope. The Keccak vector is an XKCP reference vector, not a NIST validation certificate. A deliberately false known-answer fixture is rejected. This is output-conformance evidence; outside claims review remains required.

The new `scripts/references/probe_abi_regimes.py --out <directory>` passes its honest control and **fails four required contract cases** on the inherited engine:

- `--cycles 1` emits and verifies a Fibonacci proof with 108 retired instructions; the current ABI requires a ceiling. The inherited implementation uses an adaptive budget.
- A legal store/load at address zero executes and emits LE64(1), but the prover rejects it because cell zero is reserved for dummy accesses.
- Distinct mutable data addresses `0x10000000` and `0x50000000` execute and emit LE64(1), LE64(2), but the prover rejects them because its memory argument aliases word addresses separated by 1 GiB.

A fourth case is a verified wrong-output error: a legal guest loads its first instruction as data; the reference emits `b702010000000000`, but the prover emits zero and the separate verifier accepts. The inherited loader excludes PF_X images from initial data memory, contrary to the current ABI. Archived25b already contains fix `d9a96c2` for this and `a4bbf51` for cell zero; the memory worker is adapting them to current interfaces. Historical fixes are candidates until current checks pass.

The RAM guards prevent dishonest aliasing but leave valid programs unsupported. These findings are now declared in gaps.json against the required claims they affect. Missing exact external-engine comparisons are also declared. Root reordered work: correctness and regime closure precede optimization mutations; exact baseline measurement and source/cost analysis continue concurrently.

## Security and current architecture

The inherited Construction 3 engine uses Virtual Spartan over the shared dual SIMD R1CS; BinaryTwist registers/RAM/tape and state; BinaryRouter shifts/sub-word stores; BinaryShout bytecode; one Mosaic G commitment and Ligerito evaluation argument with ring switching, plus ROM/RAM0 openings against preprocessing commitments. SHA-256 Fiat–Shamir binds the transcript, program key, input and public output. Existing module/API boundaries and standard hashes are retained. The detailed architecture, ISA expansions and reduction ledger below are historical accounts supplemented by current crates and docs/SOUNDNESS.md; the regime gaps above take precedence over old completeness language.

Actual constants remain S=149 and rho=1/8. The commission's unique-decoding formula gives 123.681174785095 bits per partial level; subtracting log2(10) gives 120.359246690208 for the ten-level query union before other terms. The GF(2^256) reduction terms and declared ROM/QROM hash framing remain under audit against the shipped geometry. No security claim is inferred from a typed 120, and no parameter reduction has been made. The existing CR-only framing caveat and proposed outside reviewer remain disclosed.

## Release-scale measurements and teams

| exact source | workload / padded cycles | prove cycles/s | proof bytes | verify ms | prover peak RSS | reason / paper comparator |
|---|---|---|---|---|---|---|
| 9a945f6 inherited release build | bound real-trace workload / 2^20 | UNKNOWN | UNKNOWN | UNKNOWN | UNKNOWN | complete source/input/host-bound stage profile running; Table 2/3 comparator retained |
| 9a945f6 inherited release build | bound real-trace workload / 2^22 | UNKNOWN | UNKNOWN | UNKNOWN | UNKNOWN | current-run proof not completed; target >=7.2M cycles/s, ~599 KiB, 11–13 ms, ~6 GiB on published M4 Max host |

The root host reports AMD EPYC-Genoa under KVM, eight online vCPUs and an eight-CPU cgroup quota, with a 16 GiB memory limit. This is a Tangle sandbox measurement environment, not the published 12-performance-core M4 Max host; no normalization is applied. Exact binary, ELF, seed and proof hashes live in the native result receipts.

All three gap leads run concurrently on copied gpt-6.1-sol/xhigh subscription profiles with the canonical skills. Runtime admits each isolated child through the maintained path. All three gap teams now have three running Runtime workers each. At the checkpoint, Runtime reports13 running worker actors plus the root (14 running actors/boxes under the isolated-sandbox contract), with one additional real-EVM assignment queued; per-box identities are recorded where attested and never inferred from queue membership. Actual live and queued counts and sandbox identities are recorded in Knowledge review/admission.md at each checkpoint; queued actors are not counted as live boxes. External RV64I/second-zkVM and real-EVM reference assignments are additional root-owned work. Admission calls have sometimes timed out at the transport boundary after registering a live worker; root recovers the existing identity and never blindly duplicates it.

Root's dependency order is in Knowledge review/plan.md; team state and approach ledgers are in teams/{prover-rate,proof-size,verify-growth}/. No performance improvement, paper-bar match, or full scientific acceptance is claimed by this checkpoint. The open referee dispute c309bb08b9af remains open: 2^14 to2^16 spans two doublings; the inherited 1.92x figure is not a fresh ruling.

## Rebuild and rerun

The Cargo workspace uses vendored licence-compatible dependencies; `.cargo/config.toml` replaces crates.io. Build from the workspace root with `cargo build --release --offline --locked`. Run `bash scripts/selfcheck.sh`, the existing real-trace batteries, and the two new reference/probe scripts above. `python3 scripts/references/probe_abi_regimes.py --out <directory>` currently prints ABI_REGIME_GAPS and exits1; it is a deliberately honest failing gate until those required regimes are implemented. The fixed Lab check still owns SOLVED, including hidden soundness probes and claims review. The original paper-speed and proof-size bar is unchanged.

## Inherited account

The material below is retained from the predecessor and must be read with its own dates, commits, hosts and caveats. It does not override this checkpoint's blockers or missing current measurements.

Clean-room Rust implementation of Magnetar (Setty, ePrint 2026/2423) from the
paper text and cited works. This handoff is the account the commission
demands: architecture, the four settlements (RV64I semantics covered, the
soundness derivation and bit level, succinctness and binding, the hash-only
Fiat–Shamir), the guest ABI per workload, how to rebuild and re-run
everything offline, the measured metrics, and — stated as plainly as we can —
what is real, what is disclosed-but-imperfect, and what remains.

## 1. What this release is

A self-contained Rust workspace (std only today; zero external crates,
vendored nothing — the library-adoption program is in flight, §10) with three
CLIs — `magnetar-preprocess`, `magnetar-prove`, `magnetar-verify` — over real
ELF64 RV64I guest programs. The verifier runs jailed, holding only a
155-byte verifying key. The shipped engine is **Construction 3**, the paper's
actual construction: Virtual Spartan over the dual SIMD R1CS → BinaryTwist
registers/RAM/tape (+ the tape-scan one-cell link) → TwistState →
BinaryRouter shift/store → BinaryShout → one MosaicPCS commitment over
Ligerito with ring switching, binding every segment/aux claim, with
cm_ROM/cm_RAM0 openings against the preprocess keys.
`magnetar.json` declares `security_bits: 120` from the landed ledger (§3.2).

Where the release train stands (this run, `magnetar-rust-20261021a`, tagged
rc102 = 9686757, 2026-10-21; the Lab gate passed the public stages — 15/15
workloads, no contract failure): **all 15 public workloads preprocess, prove
and verify at `--cycles 4096` in 91.2 s total prove wall (single
fresh-random-input runs, worst guest sha256-merkle-path 43.5 s — 6.9× inside
the gate's 300 s per-prover budget; §7)**. The headline metric result of
rc102: **prove wall and proof size are FLAT in the `--cycles` flag** —
measured at flags 4096/65536/1048576, every guest emits byte-identical
proofs at all three flags (T is trace-driven: the halting power of two,
log2T 5–15 across guests) and prove wall moves only by host noise (§7 has
the full 15×3 table). On this run's engine program, landed on top of the C3
engine: the s21 security re-derivation (rate 1/8, S=149, 123.68 provable
bits per level; the verifier derives the bound from the vk and rejects
<120 bits; proofs 8–12% smaller than rate-1/4 at equal verify) and the s20
wide-fuzz fixes (the CRITICAL JALR-imm misproof — the likely rc8 hidden
line; preprocess OOM at PT_LOAD ending 2^32; RAM-model collision rejects)
with the 171-guest wide battery; the ROM/QROM framing question is declared
in gaps.json. sha2 0.11.1 is vendored and adopted on a measured 1.5× win
(§10). The fresh-ELF battery (independent RV64I reference model,
guests/fresh/) and the wide battery run green end-to-end on every
candidate.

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
shift router covers FOUR kinds: SLL/SRL/SRA plus the W-only fourth kind
SRLW (`sext32(low32(x) >>l s)`, ROM selector lanes 12..15, emitted by
SRLIW/SRLW) — the kind the router missed until 2026-10-20 (the decode
catch-all had folded it into SRA, misproving every SRLIW/SRLW row; fixed
prover+verifier side, no VK/mvm change, regression-tested per guest ELF in
`shift_witness_prop`). The JAL-link constraint gap found and fixed
2026-10-18 (the link value rides the ROM imm constant through s2's
out-mux — exact, ROM-authenticated); disclosure history in
docs/SOUNDNESS.md. Four further correctness fixes from the fresh-ELF battery
(2026-10-20): SLTI with a negative immediate was MISPROVEN (the signed
compare read the x0 register port instead of the sign-extended immediate —
now uses the raw immediate, witness corrected, regression-gated); PASS rows
(rd=0 register shifts, FENCE) never set the taken bit (sel.pass/sel.imm/
taken.bind now satisfied); a guest halting exactly at the cycle budget now
re-proves at the doubled budget; a_rom=15 programs' mosaic layout search
now starts at the largest component.

The prior engine (M1 execution audit, 8 Fiat–Shamir replayed cycles) is
retained only for `flags=0` keys and is NOT shippable: three executed
forgery classes against it (forged aligned load; forged initial register
file; forged entry pc) are what Construction 3 closes — registers/RAM/
tape/state are now BinaryTwist/Shout arguments bound to the single
MosaicPCS commitment. As implemented (2026-10-20, after the referee's
demonstrated entry forgery @ rc7): the initial REGISTER file is bound by
TwistRegs' M0 constant (sp=0xfffff000, others 0) and RAM0 by the
preprocess commitment; the ENTRY PC is bound by a_rom+33 exact
verifier-folded unit claims on the StateIn segment at the row-0 cycle
point — pc = vk.entry_micro_pc, halted=0, retired=0, every value computed
by the verifier from the vk and checked in the MosaicPCS batch with no
error term (`verify_c3` reads `vk.entry_micro_pc`; regression:
`forged_entry_rejected` reproduces the referee's computation-skipping,
mid-entry, wrong-entry and skip-to-halt witnesses and asserts rejection);
the output tape is bound by the verifier-side final-memory fold.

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
| State tape + 33 exact unit claims + (a_rom+33) exact M0 row-0 claims | n×1 | 20 |
| RouterShift / RouterStore | 164 / 192 | 356 |
| BinaryShout (5 Φ point-instances) | (a_rom+n)×5 | ≤ 900 |
| Virtual Spartan outers/inner (r=34) | 3·34 etc. | ≤ 2^-250.4 |
| **Field-term total** | | **≤ 7,218 units ≈ 2^-243.2** |

The exact verifier-side folds (tape final-memory, state (halted, retired)
telescope, the M0 row-0 entry binding — pc = vk.entry_micro_pc, halted=0,
retired=0, values from the vk —, D1–D4, scan telescoping) carry NO error
term. RAM0/ROM openings ride the PCS rows against the preprocess keys.

PCS stack (docs/SOUNDNESS.md "RC10 SECTION-6.1 RECOMPUTE" — the operator
ruling of 2026-10-20 retired the flip-era (R+1)·4^-S form): MosaicPCS
batch + ring switch + Ligerito evaluation argument ≤ 277/2^256 ≈ 2^-247.9
(unchanged); the field-size-INDEPENDENT row — RS proximity queries at the
paper §6.1 unique-decoding bound, per-query error (1+ρ)/2 — is now the
binding term: per level ((1+ρ)/2)^S, unioned over the L partial levels of
the whole proof (G + ROM + RAM0 openings; at most L = 9 at the n ≤ 33
envelope, L = 3 at the deployed worst, fully-revealed levels contribute
nothing). LANDED parameters (magnetar.json `parameters`): rate ρ = 1/8,
S = 149 queries per level ⟹ 123.68 provable bits per level
(S·log₂(2/(1+ρ)); the pre-rc10 S=64-at-1/4 carried 43.4 under this bound),
9-level union 180.9·2^-128 = 2^-120.48, deployed worst 2^-120.70. Merkle
binding in the declared ROM/QROM framing ≤ 2^-243.4 (digest-equation
union). FS multiplier multiplies only the field rows at the 2^256 scale
(absorbed); QROM loss is the standard additive constant. DECLARED GAP: the
CR-only framing ((opened rows)·2^-128) clears 2^-120 only at L = 1
(2^-120.58); at L = 3 it is 2^-119.82 — see the release notes.

**Total for the C3 pipeline: ≤ 2^-120.48 at the n ≤ 33 envelope corner
(2^-120.70 at the deployed worst), ROM framing (the declared model).
`security_bits = 120`, provable from the declared parameters.** The packed
PCS geometry at T=2^20 sits inside the referee-tightened envelope
(n=26 ≤ 33 at R≤2) after the layout-v2 slimming (registry total_cols
2^13). The verifier DERIVES the bound from the vk-derived LigeritoParams
and rejects any configuration under 120 provable bits (mprove/pcs.rs
`check_derived_security`).

### 3.3 Succinctness and binding

One MosaicPCS commitment (cm_G) and ONE Ligerito evaluation argument per
proof, binding every segment claim to cm_G through the mosaic batch, the
ring switch and the eval argument; cm_ROM/cm_RAM0 are preprocess
commitments in the 155 B key and opened per proof (each opening carries
its own query rows; three openings per proof in total). The verifier never
sees the program: it re-derives every relation shape from (a_rom, log T)
and the vk's machine-config hash, and checks the proof against the key,
the public input, and the claimed public output. Measured (rc102, fib at
`--cycles 4096`, rate 1/8 S=149): proof 492,796 B with a fresh random input
(476,012 B with the fixed zero seed — nonzero input words enter the sparse
RAM0 commitment), vk 155 B, verify 26–38 ms single runs; proofs
byte-identical and prove wall flat across the flags 2^12→2^20 at fixed
trace (§7). Verify wall grows with the guest's trace size (26 ms at
log2T=5 … 187 ms at log2T=15, single runs) and is flat in the flag;
audit-engine growth ratios for reference (1.07× proof per 4× T, verify
flat 2^12→2^20); the proof-size growth check passes at the measured
points.

### 3.4 Fiat–Shamir

SHA-256 only, across every layer: the C3 transcript (mhash::dom registry,
MAGNETAR-CHAL challenge construction; K and F256 draws read the same
digest state), Merkle openings, RS queries. Keccak-f[1600] is implemented
and tested (a guest workload) and available as the alternative hash;
nothing in the proving machinery uses it. No algebraic hash, no elliptic
curve, no lattice, no trusted setup, no conjectured proximity gap — every
bound above is classical/proven.

## 4. Check-window fit (this run: measured green)

The gate's budget (established 2026-10-20 on this run's rc1/rc2): 20 min
total, 300 s per prover call, every workload proved at `--cycles 4096`,
verifier jailed. Measured on the rc102 tree (9686757, 24-core host, single
fresh-random-input runs, §7): full offline build 1 m 49 s (empty target
dir); 15 workloads' prove total 91.2 s (worst guest sha256-merkle-path
43.5 s — every guest < 300 s with ≥ 6.9× margin); proof growth
2^12→2^20 flag = 1.0× (byte-identical — T is trace-driven); verify 26–131
ms single runs at 4096; every row verified green. Peak prove RSS:
sha256-merkle-path 2.90 GiB, keccak-f1600 1.30 GiB against the 16 GiB cap
(scripts/peak_rss.py, /proc VmHWM). The remaining check-window risk is the
hidden fresh-ELF probes (unknown count/size) — the loader/decoder path is
fuzz-covered and the wide/fresh batteries are green.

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
cargo test --release --offline --locked    # whole workspace (443 tests at this seed)
MAGNETAR_TIMING=1 target/release/magnetar-prove ...          # per-stage wall times
```

## 7. Measured (rc102 = 9686757, 2026-10-21, single fresh-random-input runs)

Run host: AMD Ryzen AI Max+ 395 w/ Radeon 8060S, 24 cores visible (nproc),
Linux 7.0.0-38 x86_64, cgroup 16 GiB — not the paper's M4 Max; indicative,
not accusatory. Method: one fresh random 32-byte input per workload; prove
wall and peak RSS via `scripts/peak_rss.py` (/proc VmHWM sampled at 50 ms —
no /usr/bin/time on this host); verify a single accepting run per row; all
45 rows below verified green. Full 15×3 table, seeds and the paper-ratio
table: knowledge page `review/metrics-rc102.md`.

At `--cycles 4096` (prove s; verify ms single run; proof B; peak prove
RSS — per guest: prove/verify flat and proofs byte-identical at flags
4096/65536/1048576, because T is trace-driven — the halting power of two,
log2T 5–15):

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
| **TOTAL (15)** | | **91.2** | 584 | | |

vk 155 B every workload. Prove wall flat across the flag sweep at fixed
trace (fib 912/754/753 ms at 4096/65536/1048576; merkle 43.5/53.1/43.2 s);
peak prove RSS grows mildly with the flag for small guests (fib
0.09→0.17 GiB, budget-sized scratch) and is trace-dominated for big ones
(merkle 2.90 GiB at every flag). Parallelism: sum-check rounds, table
builds, matvecs and the Merkle/RS layers run chunk-parallel (std::thread,
deterministic XOR-reduce in chunk order).

- Prior-lineage audit engine (context, NOT shipped): 2^20 padded traces
  proved in ~0.7 s (1.4 M cycles/s), proofs 15 KiB, verify 1–2 ms.
- Paper Table 2/3 targets at 2^22 on 12 M4-Max cores: 7.2–8.7 M cycles/s
  prove (opt 9.5–12.8), ~599 KiB proofs, 11–13 ms verify, ~6 GiB RSS.
  Where rc102 stands (ratios vs the bar midpoints 7.95 Mcycles/s, 599 KiB,
  12 ms, 6 GiB): proof size 432,124–1,043,136 B = 422–1,019 KiB
  (0.70–1.70× — s21's S=149 rate-1/8 schedule puts proofs at roughly
  0.4–1 MiB, not the rc3-era 309–619 KiB; the fixed-zero-seed floor is
  476 KiB at fib, the fresh-random floor 422 KiB, and the largest at 4096
  across guests is evm-erc20-transfer's 1,043,136 B); verify 25–58 ms at
  log2T ≤ 12 (2.1–4.8×) and 187 ms at log2T=15 (15.6×); prove RSS
  0.16–2.90 GiB (0.03–0.48×); proving rate is the open hillclimb and far
  off the bar — flag-rate 0.02–2.98 M cycles/s (0.003–0.375×) and honest
  trace-rate 0.09–0.76 k cycles/s (0.00001–0.00010×; the paper counts
  real padded 2^22 traces, ours top out at log2T=15 — a 2^22-scale trace
  measurement is still missing).

## 8. What remains, honestly

1. The Lab gate's verdict: rc102 AND rc103 passed the full check (stage 6
   of 6, 15/15, "the pass is held", 2026-10-21) under the pre-amendment
   ruler. Ruler v6 (Drew-approved 2026-10-21 07:55Z: coverage with >=3
   programs per size class, REAL traces at every size point via the
   retired-count rule, the recorded 20b crash program, crashes marked in
   the score, a scored 2^22 fibonacci ladder) has rc107-rc111 NOT SOLVED
   on its hidden probe with all public stages green (15/15) and our wide
   battery 171/171 — the working theory (reproduced locally: fib-shaped
   true-trace 2^20 proves are OOM-killed under the 16 GiB cgroup) is the
   memory ceiling below; the memory diet is the critical path to it.
2. Paper-scale metrics (2^20–2^22), post-diet standing at rc111: the
   committed benchmark (scripts/bench-scale2.sh over guests/scale/, run
   per tag; benches/scale/rc103-scale2/ = pre-diet rows, diet rows in the
   per-step knowledge pages) — PRE-DIET every true-trace 2^20+ prove was
   OOM-killed (RSS ~2.00x per trace doubling, ~44 KiB/cycle). LANDED
   DIETS (all proof-byte-identical): memory wave 1 (kill the w_bits
   unpacked copy and the byte-per-bit G table; commit chop eliminated)
   took fib 2^18 to 9.38 GiB / 185.6 s (was 11.41 GiB / 316.0 s); the
   sparse one-hot factor (CFactor::Sparse8) killed shout's dense
   t x 2^a_rom table — sha 2^17 shout 736->13.1 s (56x), whole-prove
   881.6->154.6 s, per-doubling 51x->1.6-2.6x, peak RSS -5.6 GiB; NEW
   REACH sha256-scale 2^18 GREEN (325.2 s, 12.27 GiB, 1,011,600 B).
   Standing ceiling: 2^19 completes shout then OOMs in pcs:commit at
   ~14.4 GiB — the commit/open-leg diet (K-fold v_cur, drop e0 cols,
   stream split_table) is in flight for M1 = fibonacci 2^20 green
   (projected ~12-13 GiB). Proof bytes stay nearly flat in T (+7.2%/
   +2.3% per doubling) — the polylog signature the paper claims. At the
   largest green points we stand at 1.34–1.7x the paper's proof size and
   0.003–0.01% of its proving rate. Declared gap:
   `paper-scale-prover-memory` (gaps.json) until 2^22 runs; verify time
   25–187 ms vs the paper's 11–13 ms (wave-1 cuts landed: smp@2^15
   176->120 ms; the g-table terminal check dominates, Merkle paths ~2 ms).
3. Library adoption (§10): measure mature crates against ours; vendor
   what wins; keep the offline build green and proofs byte-identical.
4. aarch64: the FEAT_PMULL backend LANDED (mfield intrinsics/pmull_aarch64.rs:
   vmull_p64/vmull_high_p64 kernels, `is_aarch64_feature_detected!("pmull")`
   OnceLock dispatch mirroring x86_64 — PMULL.1Q is crypto-extension, not
   baseline NEON, so it stays runtime-detected with the portable fallback).
   Validated: portable-mirror property test (PMULL decomposition ==
   portable reference, 10k random + edge matrix, runs on any host) green on
   x86_64; offline cross-compile of the shipped file via rust-src core +
   --emit asm selects 4x pmull + veor/ext fold (scripts/aarch64-pmull-
   crosscheck.sh; check-style only, RUSTC_BOOTSTRAP documented); x86_64
   gates all green and proofs byte-identical. NOT validated on aarch64
   silicon — no aarch64 target installs offline and no aarch64 host exists
   here; the aarch64-gated unit tests in intrinsics.rs cover that on first
   `cargo test` on real hardware. Projection (labelled): x86_64 PCLMULQDQ
   beats the portable path 9.1–11.2x on K::mul (archbench, n=2^21) — PMULL
   is the same primitive class, so a similar-order gain is plausible, not
   measured.
5. The M1 audit engine remains in-tree for `flags=0` keys only; its
   forgery classes are documented and closed by C3 (§3.1).

## 9. Layout registry v2 (landed earlier lineage)

Registry v2 packs segments at true widths (pinned stage-consumed segments
keep whole pow2 subcubes; alu/flags/lowbits decompose exactly), so
total_cols is 8,192 (2^13) for every a_rom, zero constraint-semantic
change. Measured 4.6× on prove_vs at T=128; packed PCS at T=2^20 sits at
n=26 ≤ 33 inside the referee-tightened envelope. Full record: knowledge
page `vm/layout-slimming.md`.

## 10. Library choices (executed 2026-10-20; full table in docs/library-choices.md)

Directive (2026-10-19): reuse mature, audited, licence-compatible crates,
vendored for the offline build; our code stays only where it beats the
library we measured it against. Measured on this host (Ryzen AI MAX+ 395,
sha_ni+pclmulqdq), rule "adopt on ≥1.3× wins or audit-value parity, proofs
byte-identical":

- **ADOPTED: sha2 0.11.1** (RustCrypto, MIT/Apache-2.0, RUSTSEC-clean at
  0.11.1). Beat our hand-rolled portable+SHA-NI SHA-256 **1.53×** (64B
  transcript-style) / **1.43×** (1 MiB streams). mhash::sha2 keeps its API
  and delegates; digests (and proofs: fib/evm/keccak re-proved byte-identical)
  unchanged. Release vendor tree: sha2, digest, crypto-common, block-buffer,
  hybrid-array, typenum, cfg-if, cpufeatures, libc — sources are the exact
  GitHub commits crates.io published (static.crates.io is egress-blocked in
  the sandbox; provenance table in the doc). Fresh CARGO_HOME + fresh target:
  `cargo build --release --offline --locked` green; tests 442/442.
- **KEPT (measured, we win or parity with no audit edge):** F128 mul (ours
  2.2× faster than polyval's comparable path; polyval's PCLMUL win is a
  fixed-H UHF primitive in the reciprocal-polynomial encoding, not
  drop-in), F256 tower (binius crates.io = empty reserved placeholders,
  repo archived, different field basis), Merkle (no maintained audited
  candidate), additive FFT/RS (basis/domain-specific), Keccak (crate 1.27×
  on the permutation — under the bar, and Keccak is not on the host hot
  path), parallelism (rayon 2.7× only at 2^12-size dispatches from our
  spawn-per-call threads; parity within noise at engine sizes — migration
  recorded as a later change, a std-only persistent pool is the cheap
  equivalent), criterion (rejected: ~30-crate tree, no release-path
  value), merlin (transcript format incompatible), gf128 (does not exist
  on crates.io).

Bench harness committed at `benches/libbench` (dev-only, detached
workspace, builds offline against the same vendor tree); eval-only vendor
entries carry the rejected candidates so the harness stays reproducible.

## 11. Continuation run magnetar-rust-20261022a (written 2026-10-26, root; sections above describe the 21a @ rc102 base this run inherited)

Releases of this run (all public stages 15/15; proofs byte-identical
across rc1–rc3; the check's stage-6 hidden probe is the open axis):

| tag | commit | what landed | provenance |
|---|---|---|---|
| rc1 | b07ba242 (= 21c/rc125 code) | the 21c inheritance: DIET#9 bit-packed aux, fib true-trace 2^21 GREEN (2341.4 s / 13.98 GiB / 1,013,796 B) | selfcheck 14/14; verify ladder gate 1792908640 |
| rc2 | 15903c12 | DIET#10+13: adaptive cgroup-aware streaming-encode waves; shift-stage ytab/xfold killed (+6.45 GiB transient gone) | battery gate 1792908018 (byteid 51/51 IDENTICAL vs rc125, tests 56 ok, selfcheck 14/14); fib e20 prove 1,127.955 s / 9.834 GiB / 958,808 B (gate 1792910461, T1 MET) |
| rc3 | 112c26573 | attack-commit K1+K2+K4 (in-place butterfly Taylor shift; batched addmul dispatch — VPCL off default, 1.56× slower measured; open-leg pruned descent) + verify-lagfold kernels (fused-lag 4-acc eq-dot, chunked Montgomery invert — two wrong offset formulas caught by pins pre-release; dynamic work-stealing coset cursor; warm verify mode + compute-only growth harness) | battery gates 1792941022 + 1792946630 (byteid 51/51, tests 56 ok, selfcheck 14/14); root selfcheck at tag: gate 1792983230-e4da84c221ff exit 0. Measured: open leg e18 15.40→6.82 s (2.26×, same-job A/B), commit e18 1.33×, extend kernel 1.40×; verify e20 fib 168 vs 205 ms (0.820), stream-copy 159 vs 202 (0.787), lag21 fold 1.44× (interleaved A/B gate 1792947153); compute-only verify growth e12→e20 fib 3.53× / stream-copy 4.95× / tapeflood e12–e16 2.18× (gate 1792949337) |

**The open axis (hidden probe, disclosed):** "verify time grew 15.92×
when the trace grew 256×" (clause ≤8×, base-excluded). The byte-identical
ceiling is *proven* ~9.1–9.7× warm (Θ(2^μ) 2×2-minor defect in the
subspace-Lagrange dual rows; kernel at the 4.87 ns/mul scalar-PCLMUL
ceiling; pinned as executable obstruction tests). The exit is **Route A**:
encode on the paper's tensor (subspace-monomial) basis — same RS code
space (rate 1/8, S=149), different codeword bytes; the lag term collapses
to O(S(R+1)μ) products (<1 ms), verify flat at ~13–17 ms base, projected
growth 1.2–1.5×. Route A RESTORES the paper's encoder basis (our
Lagrange-dual basis was the deviation). Owner s10; spec + sign-off
conditions in knowledge `work/verify-scale/lagfold/route-a-spec.md` and
`review/route-a-signoff.md`; s9's salvaged WIP is commit 1391232.
rc4 = Route A landing.

**Prover-side paths in flight (approaches.md ledger, one owner each):**
W1 word-batched bit reads + W2 fused outer instance rounds (s7, orphaned
by host restart; 19 commits salvaged on
`origin/runs/magnetar-rust-20261022a/supervised-manager-00470d3de0f3`
@ 9600d1e; s11 revalidates + re-measures strictly after the
battery-masking invalidation), and paper-scale breadth (keccak /
stream-copy true-trace 2^21, quiet-window e21 fib, DIET#16 draft at
e6ad38e; owner s12). Paper-parity analysis (s5, settled): committed G is
16,384 bits/padded-row vs the paper's ≤0.5–1 kbit/cycle — a 16–32×
structural volume gap in the direct witness; double-encode + kernel
15–30×; F256 width 2–3×; top-5 moves project ~3.5–5× on e20 wall.

**Measured verify/proof trend at paper scale (rc3 code, quiet medians
where stated):** verify 50 ms @ T=2^12 → 153 ms @ 2^20 (fib, gate-backed
ladder, benches/verify-scale); proof 661,912 B @ 2^12 → 958,808 B @ 2^20
(+45% for 256× the cycles — the polylog signature; paper Table 2's
~599 KiB at 2^20 is met at e20, under it at e12–e18). Prove walls:
fib e16 29.9 s / e18 112.4 s / e20 1,127.96 s / 9.834 GiB (T1 bars
≤1,800 s / ≤10 GiB MET at e20); e21 contended floor 2,400 s timeout with
quiet projection 1,400–1,700 s / 9–11 GiB (inside T2 bars; quiet window
awaited). Hardware: Beelink Zen5-class slices (gate hosts, PSI-guarded,
slice class disclosed per row); kernel ceilings measured: GF(2^128) mul
5.27 ns, SHA-256 3.87 GiB/s (SHA never the wall).

**CHECK-DISPUTE open with the referee:** the vs:outer per-doubling
clause wording (measured 1.92×/doubling dedicated; the disputed line
spans two doublings) — `CHECK-DISPUTE.md`, dispute id c309bb08b9af.

## 11.1 THE CHECK PASSED at rc6 (2026-10-26T16:34Z) — and the run continues

Verdict on rc6 (7c8fbb6): "the check passed, and the pass is held …
Nothing for you to fix; the run continues." The hidden verify-growth
clause (rc2: 15.92×, clause ≤8×) was closed by Route A (warm growth
1.14×/1.11×/1.41×, verify flat 14–17 ms) plus DIET#1. Releases past the
pass continue under the raised bar (§ above): prove rate is the
dominant remaining gap (~4,000× vs the paper's 7.2–8.7 M cyc/s),
then proof size (~1.5–1.7× over), with verify closed and RSS on trend.
Ladder in flight: DIET#1b/#2/#3 (s16), W1/W2 sum-check kernels (s15),
e21/e22 breadth rows (s14: keccak e21 first-ever 2,4xx s; fib e21
quiet 1,055.6 s / 13.77 GiB — the pre-Route-A projection beaten).

## 11.2 Continuation releases rc8–rc9 (written 2026-10-27, root)

| tag | commit | what landed | measured (four numbers where stated) |
|---|---|---|---|
| rc8 | 46292c8f | sum-check W1+W2 (s15, both MEASURED-TRUE byte-identical at 3 layers; the s7 lineage salvaged through two dead executors; the battery-masking INVALID closed) | W1 pcs:batch 1.787× e16 / 1.143× e18; W2 vs:outer 1.403× e16 / 1.251× e18; whole-prove CPU 1.140×/1.113×; e16 wall 50.8→46.2 s (+9.9% cyc/s); byteid 68/68 IDENTICAL vs rc7 |
| rc9 | 502f2eee | witness-diet ladder COMPLETE (s16): DIET#1b small select products (content 7,362→7,064 bits/row-equiv) + DIET#2 ROM pre-decode = the paper's own §5.4 (content →6,944; proofs strictly −64 B at both scales; cm_rom+cols_rom vk move under fresh root sign-off) + DIET#3 honestly closed | verify flat 50/101 ms; RSS −2.3%/−0.8%; build_g 1.212×; committed-content trend 11,458 (rc5) → 7,362 (rc6) → 6,944 (rc9); endgame: content-parity COMPLETE, the log_t+12 cube target parity-unreachable (exact arithmetic recorded) |

Check state: the release check PASSED (held) at rc6 and rc7; rc9's
public gate green at 2026-10-27T04:06Z (verify 24.4 ms at probe scale),
stage-6 verdict pending. The outside play check has not yet passed; its
failing line is awaited as feedback. Prover-rate remains the dominant
raised-bar gap: the next owned rungs are encoder kernel parity (the
LCH14-style basis change, ledger item 7) and round-count slimming
(F256→K), plus the keccak memory diet (e21 RSS 21.76 GiB) and the e22
completion (needs quiet window or the landed memory work).

### Measured at the check trace length and the largest length reached (rc9 code, beelink-gate, slice class disclosed per row)

| workload | cycles | prove wall s | rate cyc/s | proof KiB | vk B | verify ms | peak RSS GiB |
|---|---|---|---|---|---|---|---|
| fibonacci (check scale 2^12) | 4,096 | ~15 | ~273 | 529.9 | 155 | 24.4 (cold, rc9 gate) | 0.47 |
| fibonacci-scale | 2^20 | 776 | 1,351 | 936.3 | 155 | 51 (cold) / 16.31 (warm) | 7.0 |
| fibonacci-scale (largest green) | 2^21 | 1,055.6 | 1,987 | 990.0 | 155 | 50 (cold) | 13.77 |
| stream-copy-scale (largest green) | 2^21 | 1,289.2 | 1,628 | 1,049.7 | 155 | 53 (cold) | 13.78 |
| keccak-f1600-scale (largest green) | 2^21 | 2,005.9 | 1,046 | 1,231.2 | 155 | 50 (cold) / 30.8 (warm) | 21.76 (uncapped class) |
| fibonacci-scale | 2^18 | 142.6 (rc6) → 88.4 CPU s (rc8) | 1,838–2,082 | 763.0 | 155 | 101 (cold) | 3.24 (rc6) → 4.83 (rc7 wave model) |

Trend vs paper Table 2/3 @ 2^22 (7.2–8.7 M cyc/s, ~599 KiB, 11–13 ms, ~6 GiB):
rate 3,600–6,900× below (structural — the owned kernel-parity and
round-slimming rungs); proof 1.65–2.05× over at 2^21; verify at the
paper's own line (14–17 ms warm, flat in T); RSS 2.3–3.6× at 2^21
(on trend per cycle; keccak-class tapes are the memory-diet target).
The 2^22 rung is the open gap named in gaps.json.
