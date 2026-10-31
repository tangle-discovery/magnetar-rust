---
kind: evidence
---
# Algebra and materialization audit

Owner: sandbox-a2ded6bd5c9f. Branch `runs/magnetar-rust-sandbox-20261031f/sandbox-a2ded6bd5c9f`. Product source remains frozen incumbent `9a945f651e3b2f2e1b1e78901c497ea10b9872e5`; only the assigned artifacts directory changed. Working commits: `01e34d44ee98b4a3bcf3a2afccb31d0f55bbb70c`, `d8e8233` and the final evidence commit reported in the Knowledge check-in. No tuning is promoted.

The gate does not clear: the unmodified Virtual Spartan verifier accepts a deliberately unsatisfiable relation. There are also field-size, virtual-segment and cross-step mismatches. These precede any performance decision. This is evidence for root/independent review, not scientific acceptance of the implementation.

## Reproduction and provenance

From the repository root:

```bash
PATH=/opt/cache/cargo/bin:$PATH RUSTC_WRAPPER= bash artifacts/prover-rate/algebra/rerun.sh
python3 artifacts/prover-rate/algebra/model.py
python3 artifacts/prover-rate/algebra/small_measure.py
PATH=/opt/cache/cargo/bin:$PATH RUSTC_WRAPPER= MAGNETAR_THREADS=8 bash scripts/selfcheck.sh
```

The first command builds offline and locked, compiles a separate audit executable against the incumbent libraries, prints the adversarial acceptance and geometry, and executes the scale guest to count actual rows. The second produces logical work tables and historical hashes; the third reruns a bounded honest CLI proof. These commands require the repository source and Rust toolchain; the Knowledge pages alone are not a hermetic standalone checkout. All research is consequently `kind: evidence`.

Rust 1.90.0 (`1159e78c4747b02ef996e55082b704c09b970588`, LLVM 20.1.8), Cargo 1.90.0. Release settings: opt-level=3, thin LTO, codegen-units=4, panic=abort. Toolchain absent at arrival; `cargo build --release --offline --locked` first failed exit 127. After installing fixed Rust 1.90.0, missing environment wrapper `sccache` caused exit 101. Clearing RUSTC_WRAPPER and adding `/opt/cache/cargo/bin` fixed the build. First completed build: 26.42 s; final cached offline build also passed. No package dependencies were fetched by Cargo.

Host as reported by lscpu: Intel Core i9-9900K @ 3.60GHz; 16 logical CPUs enumerated, CPUs 0–7 online, PCLMULQDQ present. Linux 6.8.0-146-generic, x86_64. Do not equate container CPU numbering or sampled threads with dedicated physical cores. `provenance.json` retains full lscpu, affinity/cgroup observations, source/input/native-binary hashes. Native prover SHA-256: `83ae6b7887d8f63cfcc11f1229254f4bcd08f1218c81d68956be4c4142084fef`.

Mounted commission, previous, claims, full original source packet, profile and three canonical skills were copied byte-for-byte under inputs/ and skills/. No children were spawned; effective model subscription routing beyond the supplied codex/openai/gpt-6.1-sol xhigh profile is not independently measured. Root alone owns fleet observation, hidden acceptance and integration.

## Required claims: source audit and falsifier

| Required seam | Source anchors at frozen main | Observation and gate |
|---|---|---|
| Dual SIMD shared witness | `mspartan/src/virtual.rs:27-65,140-176,215-244,249-334`; `mprove/src/protocol3.rs:541-576` | Both relations have common q, m and witness layout; one packed WitnessBits object; shared instance challenges, separate row challenges; six terminal coefficients and one inner check. This part matches §5.3 algebraically, conditional on transcript binding. |
| VS message-before-challenge order | `mspartan/src/virtual.rs:215-246,333-342,425-483`; `mspartan/src/lib.rs:54-57,184-196`; `msumcheck/src/lib.rs:425-435` | ChallengeSource has only draw methods; no outer polynomial absorption, no six-terminal absorption before alpha, no inner polynomial absorption. The SHA-256 transcript's counter does not bind prover messages (`mhash/src/transcript.rs:128-160`). Falsifier accepts an impossible relation. |
| Commitment before reductions | `mprove/src/c3.rs:518-522,900-909,1073-1077`; `mprove/src/pcs.rs:654-658,788-794` | C3 runs VS and subsequent reductions before constructing/absorbing cm_G. Construction 3 requires cm_G first. Absorbing it only before PCS batching does not retroactively bind earlier challenges. |
| Virtual segments uncommitted and discharged | `mprove/src/protocol3.rs:500-513`; `mprove/src/pcs.rs:45-61,128-193,462-464,758-767`; `mprove/src/memwire.rs:1504-1537` | The consumer map is descriptive. Mosaic actually commits every real segment subcube and maps all VS claims to the PCS; memory checks use fresh priors on those committed segments. A common eventual commitment links them, but this is not the required no-commitment virtual-segment construction. |
| Compact tape/Shout binding | `mprove/src/memstages.rs:654-666,901-918,1173-1182`; `msumcheck/src/compact.rs:1648-1664` | The compact engine records a polynomial and draws its challenge without absorption; recording/verification bridges only draw. Same missing binding class as VS; this audit's executed forgery targets VS only. Mosaic batching does absorb its round messages (`mpcs/src/mosaic.rs:1266,1572`), so do not generalize the defect to every engine. |
| Shout one-hotness | `mprove/src/memstages.rs:3391-3418` | H1 contains eq*OHF*OHF, two identical eq*OHF terms that cancel, and the public origin term. On Boolean cycles it checks sum_m OHF(m)^2=1, which permits every odd-weight bit row. This is not the §4.4 collision/Frobenius refinement. Additional H2/H4 constraints need an independent proof that they exclude multi-hot rows; this audit does not assume they do. |
| Actual fields | `mprove/src/memwire.rs:115-135`; `memstages_stages.rs:45-70`; `memwire_stages.rs:94-100`; `mmem/src/dep/field.rs:11-34` | Reg/RAM/scan/state/router arithmetic and challenges are F128/u128. F256 serialization is only an embedding. Tape/Shout sum-check arithmetic is F256, but fresh weighting points and Shout gamma use F128 (`memstages.rs:1219-1220,3348-3350,3635-3636`). The ledger's all-F256 premise is false. |
| Cross-step | `mprove/src/protocol3.rs:180-247`; `marith/src/s1.rs:1005-1008`; `mprove/src/memwire_stages.rs:135-157,162-235` | Conversion rejects all next_rows. The replacement state check consumes only halted/retired increments and proves their final XOR. It does not receive adjacent StateIn/StateOut values or prove their equality. Gated JALR target resolution is not a general adjacent-cycle chain. Full trace-level counterexample remains unexecuted here; source-level general-chain proof is missing. |
| Initial/final state | `mprove/src/c3.rs:149-174`; `memwire_stages.rs:162-235`; `c3.rs:1063-1071` | Exact row-zero unit claims bind entry, halted=0, retired=0 through PCS; state sum binds final halted/retired XOR, and verifier range-checks retired. These exact equations add no error, but cannot substitute for the missing all-cycle chain. Register M0/RAM0 and output final folds still require their memory/PCS arguments. |

All source paths above are beneath `crates/` unless prefixed with docs/. No shared field/hash/transcript/PCS implementation was forked or edited. The memory field wrapper delegates multiplication to the same mfield::K implementation; its smaller field is a protocol discrepancy, not a separate mature library replacement.

The audit executable uses q=1, m=2, a binary C entry at (row 0, public-one column 1), and zero A/B. Thus 0×0=1 is unsatisfiable for every bit witness. It predicts the transcript, supplies zero outer polynomials/terminals and witness segment, and constructs the inner polynomial `k*(X^2+X)` with Boolean sum zero and the required value at the known challenge. Output:

```text
UNSAT_VIRTUAL_SPARTAN_ACCEPTED=true
DAMAGED_PROBE_REJECTED=true
```

This is a standalone reduction forgery against the actual library, not an executed false-output C3 CLI forgery. It is decisive against treating the VS soundness bound as established. Mutating the probe's coefficient breaks the Boolean-sum check and is rejected.

## Soundness accounting: conditional arithmetic, no certificate

S=149 and rho=1/8 are actually configured. Per-level unique-decoding arithmetic is 123.681174785 bits. The n≤36 PCS schedule admits up to four G levels and up to three each for ROM/RAM0; the ten-partial-level union is 120.359246690 bits. ROM digest-equation count 149×(102+69+69)=35,760 gives 240.87394 bits under the ledger's declared ROM equation model. The CR-only framing and formal QROM treatment remain separate unresolved assumptions; neither arithmetic calculation repairs transcript order.

At this Fibonacci T=2^20 geometry, G has l=33 and packed n=26, dims [(20,6),(15,5)], R=1. Ring-switch sum-check has l−8=25 rounds, whereas the committed F128 packed table has l−7=26 variables; do not confuse them. The envelope examples in audit.log cover n=17,24,25,26,33,34,35,36; this is schedule execution, not a paper-scale proof at every corner.

| Term | T=2^20 dimensions/degree | Conditional charge and limitation |
|---|---|---|
| VS | two 33-round degree-3 outer checks; one 13-round degree-2 inner | Ideal interactive bound including two tau zero-tests and one six-value linear batch is (2×33 + 2×3×33 + 2×13 + 1)/2^256 = 291/2^256. Actual FS prerequisites fail. |
| Reg identities | a=6,d=2,p=2: six checks, a+n=26 rounds, address degree 3/cycle 4 | Ledger's conservative identities 624 units, Δ* 552, nonempty 276, bitbind 234 =1686 units must be repriced at 2^-128, not 2^-256. |
| RAM identities | a=27,d=3,p=1: four checks, 47 rounds, degree 4/5 | Ledger's 940+552+348+376=2216 units likewise at 2^-128. |
| Tape-scan | a=1,d=1,p=1: four checks, 21 rounds, degree 2/3; two components | Existing conservative 588 units at 2^-128. |
| State | 20 degree-1 rounds | 20/2^128 for the implemented final-XOR identity; a general chain is not established. |
| Routers | shift 41 rounds (degree ≤4), store 32 (degree ≤6) | Conservative 164+192 units at 2^-128; phase-aware tighter schedules do not fix the field mismatch. |
| Tape | nine SC cubes of 25,30,32,30,33,29,33,29,26 vars for 8-byte output | Compact rounds F256, variable degree by public factor positions. Worst-output ledger sums [50,95,76,531,603,63,104,78,52] total1652 at lt=lq=20, not the actual lq=3 output. Weighting points are F128; detection and FS terms require new derivation. |
| Shout | six H1..H6 checks, vars 26,26,23,26,28,14 at a_rom=6; max degrees 3,2,2,3,2,2 | Conservative max-degree sum338/2^256 for these shapes alone (H1's ROM rounds have degree2, lowering the position-based sum to332); F128 gamma/weight tests are separate. This differs from the old five-instance prose ledger. |
| Mosaic/ring/Ligerito | l=33, l'=25, mu0=20,R=1 | Conventional terms (2l+1)+(2l'+2)+(2mu0+S(R+1)+R+2)=67+52+341=460 units/2^256 for G only. ROM/RAM0 openings must be added at their own shapes. |
| Exact equations | segment split; M0 row zero; public final folds | Zero extra algebraic error, conditional on the commitments and valid reductions that authenticate their claims. |

Even repricing only the existing conservative F128 memory/router/state rows totals 4866/2^128, corresponding to a 115.751-bit bound. This is a failure to certify 120 bits from those bounds, not proof that actual security equals 115.751 bits. It excludes additional F128 weighting tests, missing bindings, and any global QROM loss. No full numerical soundness claim is made. The n≤36 schedule envelope does not itself bound every CPU/memory term at lt=20: supported trace and ROM axes need their own worst-shape derivation.

## Concrete work at true T=2^20

Workload: `guests/scale/bin/fibonacci-scale.e20.elf`, input=32 zero bytes. Executed rows: 732,653 through first halted row, retired RV64I instructions 732,652, padded virtual T=1,048,576. Static expansion: 33 blocks→33 rows; dynamic nonpadding ratio ~1.000001365 including the first halted row. General RV64I register shifts expand further; this trace is not evidence for a universal expansion factor. The normal short fibonacci ELF with a large --cycles flag truncates to a short trace and is not this workload.

q=T (C=1), w_vars=4096, m=8192. Binary constraints=4288, field constraints=30, both next_rows=0. Binary nnz(A,B,C)=(7454,7336,811), total15601; field=(68,3138,192), total3398. Union rows=4288 and30. Shared witness: 512 MiB; a dense q×m F128 z table would be128 GiB, and six q×m F256 ABC tables would total1.5 TiB. Those dense tables are reference alternatives, not production allocations.

Production sparse/lazy outer work:

* Instance round k=0..19 processes q/2^(k+1) pairs: 524288,262144,...,1. All instance rounds total q−1 pairs per relation; combined union-row pair visits=4,527,746,850. The binary path uses masked bit operations at k=0; subsequent paths operate on F256 folded rows. No outer bound on nonzero witness density is assumed.
* Row rounds per relation have 4096,2048,...,1 pairs (8191 total), degree3. Shared inner has the same13 pair counts, degree2. `round-work.csv` lists every round rather than extrapolating from a time ratio.
* Lazy reconstruction repeats a full original witness scan in each of19 post-first instance rounds: 10,200,547,328 logical source bytes if weights are nonzero. Clearing temporary folded rows writes137,438,691,328 logical bytes. These are source-loop counts, not measured DRAM bytes. Each set bit also causes a32-byte read and write in an F256 accumulator; exact set-bit and cache traffic remain UNKNOWN.
* Combined matrix entry visits over the instance rounds are29,882,805,138 (first round shares entry loads for two instances, subsequent rounds walk both rows). A tuple occupies32 bytes, but the base matrices fit in cache; multiplying visits by32 is not a DRAM counter.
* At the phase boundary both engines separately compute a full folded witness; the binary engine's cache is reused by the inner check and the field engine's equal cache is discarded. Per-segment claims then rescan packed witness windows despite the existing full w_fold. These are further materializations available for a faithful redesign after gates.

Mosaic:59 components,31 extras, 7,281,311,808 content bits, 2^33 allocated bits=1 GiB. Witness-segment content is3,066,036,224 bits. All eleven nominally virtual segment families are included. The six RAM address components alone span6×2^(20+9) bits=384 MiB when bit-packed; nominal sparsity does not eliminate their committed cube volume. Components, exact widths, bases and allocated sizes are listed in audit.log. The auxiliary and witness data use packed tables; transient folded F256 tables and claim fan-out remain stage-specific costs.

Sparse memory audit: `memwire.rs:554-579` allocates `eh[r_n*w_n]` per address round, then `:635-686` either scans write buckets per query or fans writes across read buckets. R distinct reads and W distinct writes give O(a·(R·W + T·min(R,W))) worst-case work plus cycle folds; zero-increment skips can reduce this. At R=W=T=2^20 the kernel alone is16 TiB. This is a §4.4 construction mismatch in the broad address-diversity regime; the Fibonacci trace's tiny address sets do not exercise it. Exact per-proof R/W counts and native memory traffic were not instrumented here.

Compact sparse drivers enumerate `projected_support_count × 2^free_variables` per product/round (`msumcheck/src/compact.rs:1450-1508`), and dense products enumerate the entire remaining half cube. Support projections must sort/deduplicate. A driver that merely matches Boolean zero support is insufficient: mixed pairs can have nonzero interior products. Tape EQM binds q first to keep router fibers pair-closed (`memstages.rs:1704-1711`); the incumbent has explicit pair-closed regression cases (`compact.rs:2419-2546`). Do not delete mixed-zero pairs or enforce claimed sparsity by data-dependent omissions.

## Measured evidence and model comparison

Literal rows below distinguish missing true-scale measurements from the bounded run. Individual stage CPU counters were not collected. RSS at stage marks is process high-water to that point, not an isolated allocation peak.

stage | elapsed_s | cpu_s | rss_kib | work_units | threads | paper_model
--- | --- | --- | --- | --- | --- | ---
vs_outer_T20 | UNKNOWN | UNKNOWN | UNKNOWN | 4,527,746,850 union-row pair visits;19 full W rescans | configured8 in geometry probe; no T20 prove observation | §4.2 O(q*nnz+q*m), §5.3 dual outer/shared inner
mosaic_batch_T20 | UNKNOWN | UNKNOWN | UNKNOWN | l=33;59 components; claim_weight UNKNOWN | UNKNOWN | §5.2 batching committed claims
whole_prove_T12 | 3.694082381 | 10.015260 | 307828 | true padded virtual T=4096, zero32 seed | sampled max17; MAGNETAR_THREADS=8,RAYON_NUM_THREADS=8 | proof generation, not paper-scale rate
vs_outer_T12 | 0.598 | UNKNOWN | UNKNOWN | 12 instance rounds+13 row rounds per relation | whole-process max17; stage max UNKNOWN | §4.2 linear base model; lazy rescans add log(q)
prove_vs_T12 | 0.612 | UNKNOWN | 19116 HWM-so-far | two outer+one inner+segments | stage max UNKNOWN | §5.3
mosaic_batch_T12 | 1.755 | UNKNOWN | 307828 HWM-so-far | component claims; exact work UNKNOWN | stage max UNKNOWN | §5.2

The small CLI proof verifies. Peak threads can exceed the eight requested workers because std scoped threads and the Rayon pool coexist. CPU/wall≈2.71 effective cores for this one run; this is not a contention-adjusted throughput claim. Default threading is available_parallelism for scoped engines (`msumcheck/lib.rs:500`) and a separate Rayon pool; set both controls for comparable runs.

§4.2's matvec and geometric pair work are linear in q with fixed machine dimensions. The lazy reconstruction instead pays repeated original-witness passes across log q rounds: O(q·w/128·log q + popcount(W)·log q), plus O(q·nnz). That difference is structural. §5.3's shared instance point/shared inner are implemented, but committing virtual segments and using independent fresh auxiliary priors increases volume and departs from the required construction. §4.4's linear-T promise is not established for the distinct-address matrix path. No slow field multiplication constant explains these loop-nest differences.

## Historical binding and interpretation

`historical-source-bindings.json` hashes exact git objects at22a rc3 `112c26573e242ca91f60ab1f885e1ca956c6faac` and old sweep evidence commit `24dc2b507741ffa4ce235cae1e444731bf6ae9fe`. Both Cargo.toml objects explicitly have opt-level=3. Compiler optimization is therefore not the missing historical switch.

The 1.216→4.482 s series is the 2026-10-20 verify-scale sweep, introduced by24dc2b5, not an isolated measurement on22a rc3 (2026-10-25). Paths: `benches/after-vsouter/stages.csv`, `summary.csv`, `logs/verify-scale.{14,16}.log`. Fixed ELF/input recipe: `guests/bench-bin/verify-scale.elf`, `scripts/bench-scale.sh:94-107`, seed LE64(2640/10576)+24 zero bytes; retired15867/63483, T2^14/2^16. Exact historical ELF/log/script hashes are in the artifact. Native executable hash and precise CPU receipt are missing from that sweep directory; do not import the newer Beelink host identity into it. Prior narrative associates this older lineage with GTR, which remains inherited context, not a new host measurement.

Raw quadrupling ratio=3.685855263. True doubling factor=sqrt(4.482/1.216)=1.919858136. Before-series17.4→84.9 s has true-doubling factor2.208916102. The old prose's 'quadratic tendency' is not proof of a quadratic exponent; the surviving lazy path also has the rescan log factor. No single pair of wall timings proves an asymptotic class. Retain `CHECK-DISPUTE.md` and unresolved referee id `c309bb08b9af` unchanged; this audit is not its ruling.

The '~1000x off' observation is not independently bound to an exact22a rc3 source/binary/input/host receipt here. The mounted previous file gives948–1203 cycles/s for rc2, a different source. `benches/verify-scale/e20/prove.log` records998.215 s/10,560,253,952 RSS bytes and a127.899 s VS outer, but was committed at e6431fa3; its source differs materially from rc3 in14 Rust files. It cannot be relabeled as an exact rc3 measurement. Later handoff tables and gates likewise need their own source/host bindings. This audit makes no cross-machine speedup claim.

The mounted handoff's2^21/2341 s '~0.5M cycles/s' is a units error. Padded rate=895.835968 cycles/s; at its cited retired count1,465,017, retired rate=625.808202 instructions/s. These arithmetic corrections use inherited observations only. `benches/scale/s14-e21/README.txt` itself names3f04b58 (rc123), AMD Ryzen AI Max+395,24 cores,16GiB cgroup, seed cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2; the carried rc125 narrative is a lineage account, not evidence every row was rerun at rc125.

## Ranked redesigns after correctness clearance

1. Restore commitment-first transcript binding, absorb every message before its challenge, rederive actual fields and prove the all-cycle chain. These are correctness repairs and may cost time/memory. They are prerequisites, not promoted speed improvements.
2. Restore virtual-segment discharge and commit only direct/auxiliary components. It attacks both excess G volume and redundant fresh priors. The bounded run's batch is47.5% of wall and VS outer16.2%; eliminating batch entirely would bound that local whole-prove gain at1.905x, eliminating VS at1.193x. Those are Amdahl limits for this run, not predictions for T20 or measured gains. A full T20 stage profile remains necessary before choosing the production dominant-stage rewrite.
3. Replace repeated witness refolding with bounded cached/blocked incremental folds and reuse the final shared w_fold for segment claims. It removes the log(q) witness-pass factor and redundant boundary fold; a full dense F256 q×w table is128GiB at T20 and is not a viable default. Choose cache boundaries from measured resident memory, and pin exact round polynomials/rejection behavior after the transcript repair.
4. Replace R×W address-kernel construction with a factorized suffix/prefix contraction or paper-faithful BinaryTwist algorithm. This is the largest worst-case scaling barrier even though it is not dominant on the bounded Fibonacci trace. A diversity ladder varying distinct addresses independently of T is the decisive audit.
5. Reduce base-witness/constraint volume with paper-style packed word selections and evaluate grouping several transitions per SIMD instance. q=T is the current choice; grouping alone shifts q/m and does not guarantee a gain. Only after these representation costs are addressed should a field/SIMD kernel comparison decide adoption.

No redesign prototype is promoted. All source/code additions are audit artifacts; shared implementation interfaces remain unchanged. All completed selfchecks returned14 passes,0 failures,0 skips, including17 byte flips, wrong-output and cross-key rejection. Growth was1.0x because the default short guest is trace-driven; it is not a true-scale certificate. The accepted impossible VS proof remains a failing cryptographic check despite those green development probes. Full hidden acceptance and independent references remain root-owned and unassessed here.

## Unknowns and next useful audit

TrueT20 stage CPU/wall/RSS and measured per-round active-thread count belong to the stage-profile worker; no complete result was available to this worker when preparing this report. Its Knowledge read returned a pending receipt rather than content; no repeated read was issued. Exact hardware DRAM traffic, per-proof popcounts, sparse projected supports, claim weights, and distinct-address counts remain UNKNOWN. The CSV explicitly separates exact index geometry from dense upper bounds and data-dependent visits. No hardware counter was invented.

Next useful work is independent rerun of the unsatisfiable VS proof, then root-directed shared transcript/field/state repair. For performance, combine the true-scale profile with this source cost model; do not infer a dominantT20 stage from a small point. The original build failures and the first rerun-script path error were corrected; there is no external command blocker now. No required claim is marked settled by this audit.

Published artifact pages accompany this report under `work/prover-rate/artifacts/algebra/final/`: audit.rs, rerun.sh, audit.log, model.py, derived.json, round-work.csv, historical-source-bindings.json, small_measure.py, small-measure.json, small-prove.log, small-verify.log, selfcheck-final.log, build-final.log, provenance.json and manifest.json (each page name adds .md). Each code/log page contains the exact file in one fenced block.
