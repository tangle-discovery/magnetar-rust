---
kind: evidence
---
# Tape construction: ready for root review

Integrate the dedicated tape module after the proof-size peer checks the reduction and root repeats the native gates. The construction keeps every execution-bound claim and produces the incumbent proof bytes. On one matched execution, tape wall time fell from **[5.684 s to 0.422 s](../../artifacts/prover-rate/d/tape-construction/paired-final/results.json.md)**; whole proving fell from **[50.211 s to 44.850 s](../../artifacts/prover-rate/d/tape-construction/paired-final/results.json.md)**. Confidence is strongest in message compatibility and native rejection behavior. The speed result needs independent repetition. [Matched measurements](../../artifacts/prover-rate/d/tape-construction/paired-final/results.json.md)

The change covers every tape reduction. Public input reads keep the existing fixed-length input relation; the live Virtual Spartan engine stays with its owner. JointPCS, C3 statement binding, verifier, key, field kernels and shared transcripts retain their source. Full-system established security remains **[0 bits](../../artifacts/prover-rate/d/tape-construction/start-receipt.json.md)**, target **[120](../../artifacts/prover-rate/d/tape-construction/start-receipt.json.md)**. Required claims and dispute `c309bb08b9af` remain **OPEN**. Root chooses any full-scale follow-up.

## Checked behavior

The locked offline release build, selfcheck, fresh current-binding check, and native I/O scenarios pass. Selfcheck reports **[14 PASS, 0 FAIL, 0 SKIP](../../artifacts/prover-rate/d/tape-construction/rerun-parallel/selfcheck.log.md)**. [Build](../../artifacts/prover-rate/d/tape-construction/rerun-parallel/build.log.md), [selfcheck](../../artifacts/prover-rate/d/tape-construction/rerun-parallel/selfcheck.log.md), [binding](../../artifacts/prover-rate/d/tape-construction/rerun-parallel/current-binding.log.md), [native scenarios](../../artifacts/prover-rate/d/tape-construction/rerun-parallel/native/commands.json.md)

Independent construction methods agree on every coefficient, individual factor final, residual claim and transcript continuation: arbitrary correlated packed columns against the dense engine; separated selector axes against the compact engine; and full tape proofs against the incumbent for empty output, mixed emission lengths, carries and dense emission rows. Native small proofs and the measured execution proof are byte-identical to their incumbents. [Differential checks](../../artifacts/prover-rate/d/tape-construction/rerun-parallel/differential.log.md)

Native generated guests cover empty I/O, input length, reads at byte offsets crossing and beyond the input end, right zero padding, every legal write width, output order, and halted padding. Malformed input and write lengths reject. Changed input, output, output length, requested budget, tape-check order, missing checks, reduction coefficients, public factor finals, and either limb of the terminal tape residual reject. A changed D4 residual reaches the Mosaic batch check and fails there. The existing jail-verify and cross-key checks pass. [Residual authentication](../../artifacts/prover-rate/d/tape-construction/rerun-parallel/native/read-boundaries-order-reductions.log.md)

## Measured scope

The frozen source is `7a816239`, based on requested root `e928eeb7` through merge `d2b45fc3`. The paired modes use the same release executable; `MAGNETAR_TAPE_LEGACY=1` selects the unchanged incumbent driver. Compiler, executable and source content fingerprints, exact ELF/seed, request, commands and native usage receipts are retained. Count helpers use a separate target directory. [Freeze](../../artifacts/prover-rate/d/tape-construction/paired-final/freeze.json.md), [commands](../../artifacts/prover-rate/d/tape-construction/paired-final/commands.json.md)

The host is AMD EPYC-Genoa, x86_64, with an [eight-CPU cgroup quota and CPU set 0–15; the run requests four workers. Rust is 1.90.0](../../artifacts/prover-rate/d/tape-construction/paired-final/freeze.json.md). The generated guest [retires 42,013 RV64I instructions, produces eight bytes and occupies 65,536 trace rows, including 23,523 halted rows](../../artifacts/prover-rate/d/tape-construction/paired-final/genuine-e16-trace.log.md). Its output also matches independent integer addition of the first seed word and the loop count. [Execution receipt](../../artifacts/prover-rate/d/tape-construction/paired-final/genuine-e16-trace.log.md)

| Quantity | Incumbent | All tape checks in runs |
|---|---:|---:|
| Tape marker wall time | [5.684 s](../../artifacts/prover-rate/d/tape-construction/paired-final/results.json.md) | [0.422 s](../../artifacts/prover-rate/d/tape-construction/paired-final/results.json.md) |
| Whole prover wall time | [50.211 s](../../artifacts/prover-rate/d/tape-construction/paired-final/results.json.md) | [44.850 s](../../artifacts/prover-rate/d/tape-construction/paired-final/results.json.md) |
| Whole prover CPU time | [125.889 s](../../artifacts/prover-rate/d/tape-construction/paired-final/results.json.md) | [109.129 s](../../artifacts/prover-rate/d/tape-construction/paired-final/results.json.md) |
| Whole-process kernel peak RSS | [1,587,144 KiB](../../artifacts/prover-rate/d/tape-construction/paired-final/results.json.md) | [1,586,592 KiB](../../artifacts/prover-rate/d/tape-construction/paired-final/results.json.md) |
| Complete proof | [948,888 B](../../artifacts/prover-rate/d/tape-construction/paired-final/results.json.md) | [948,888 B](../../artifacts/prover-rate/d/tape-construction/paired-final/results.json.md) |
| Tape section | [35,564 B](../../artifacts/prover-rate/d/tape-construction/audit-final-contracted.json.md) | [35,564 B](../../artifacts/prover-rate/d/tape-construction/audit-final-contracted.json.md) |
| Key | [155 B](../../artifacts/prover-rate/d/tape-construction/paired-final/results.json.md) | [155 B](../../artifacts/prover-rate/d/tape-construction/paired-final/results.json.md) |

All table figures come from the [paired receipts](../../artifacts/prover-rate/d/tape-construction/paired-final/results.json.md) and [codec audit](../../artifacts/prover-rate/d/tape-construction/audit-final-contracted.json.md). Tape markers measure wall slices; CPU and peak RSS describe the whole process. The memory peak therefore cannot establish tape-specific memory savings. Small native cases are retained: empty I/O and the mixed read case expose fixed construction overhead, while the all-write-length case improves in this pair. This single ordered pair has no warm-up or median and carries no paper-hardware normalization. The earlier seven-check variant has its own [separate measurements](../../artifacts/prover-rate/d/tape-construction/paired/results.json.md).


A separate native guest emits [5,000 bytes](../../artifacts/prover-rate/d/tape-construction/tape-heavy-parallel/results.json.md). With the same workers and frozen executables, tape wall time falls from [6.492 s to 2.753 s](../../artifacts/prover-rate/d/tape-construction/tape-heavy-parallel/results.json.md); whole wall time falls from [12.829 s to 9.337 s](../../artifacts/prover-rate/d/tape-construction/tape-heavy-parallel/results.json.md), CPU from [30.175 s to 18.084 s](../../artifacts/prover-rate/d/tape-construction/tape-heavy-parallel/results.json.md). Its proof is byte-identical. The previous serial routing implementation reduced CPU but lost wall time; [that losing attempt](../../artifacts/prover-rate/d/tape-construction/tape-heavy/results.json.md) motivated independent prefix sums on the existing worker pool.

## Construction and necessary execution work

The owned files are [cycle contractions](../../crates/mprove/src/tape_construction.rs.md) and [routed-byte contractions](../../crates/mprove/src/tape_construction/routed.rs.md). The [seam patch](../../artifacts/prover-rate/d/tape-construction/integration.patch.md) adds the module and changes the nine tape prover calls. C3 needs no source edit.

The incumbent uses compact factors and sparse drivers, so the logical Cartesian cubes are not always fully allocated. It nevertheless folds dense factor-owned tables to F256: the scattered trace-tape factor can allocate `64*T` field values, and the carry-j factor owns `256*T` bits. Logical carry checks span `T*2^10` and `T*2^13`; the trace-length tie spans `T*2^12`. Public sparse selectors reduce some walks but leave repeated execution-column field folding.

For the cycle-first checks, write the polynomial as `eq(tau,u) * sum_s c(s)*product_i W_i(u,column_i(s))`. Contract the public suffix into coefficients grouped by witness-column tuple before walking execution rows. At each cycle round, pair runs carry the affine values `lo + X*(lo+hi)`. Equality interval sums integrate their products exactly. After binding every cycle coordinate, expand only the original small suffix factors, preserving each individual final.

For the routed checks, retain the existing pair-closed routing support for the initial q/bit/j rounds. Public byte data lives on its own output-sized domain. Fixed support chunks compute independent prefix sums on the existing worker pool; exact field addition preserves the messages and serial transcript boundaries. Every execution factor stays as run columns. Once those initial coordinates bind, contract the length suffix and integrate cycle runs. The final length suffix has only the original small factors. Empty output retains its real terminal factors and length checks.

Construction scans packed execution data and public data. With trace length `T`, padded byte length `L`, address width `q`, unique bit-column count `C`, contracted tuple count `G`, and surviving run boundaries `R_r`, the work is explicitly:

- packed preparation: `O(T*C)` bit/index reads; the existing routing witnesses include `16*q*T` packed bits;
- public data and routing prefix: output-sized storage and support, with the existing sumcheck round/degree factors;
- cycle rounds: one geometric `O(T)` equality accumulation plus grouped run products, bounded by their actual `R_r`;
- suffix scratch: bounded by the original small suffix and factor count, independent of `T`.

The required execution scan remains. Run lists compress repeated offsets and halted/zero-emission rows; they preserve arbitrary correlated cycle-first witness bits. For honest tape data, run changes follow actual emission bytes rather than a full cycle-by-selector field cube. The routing prefix retains the incumbent pair-closure premise; this is a prover construction premise, with the same verifier and authenticated residuals. No verifier trusts the run lists or routing hints.

## Bytes, errors and assumptions for the audit peer

There are **zero added proof bytes**, **zero added key bytes**, **zero added reductions**, and **zero added error terms**. Every round retains full F256 support and the existing framing, schedule and challenge order. Every base-factor residual uses its original component and variable order and remains authenticated by current jointPCS. [Before/after byte and degree audits](../../artifacts/prover-rate/d/tape-construction/audit-final-legacy.json.md)

The measured tape schedule sums to `677/2^256` under the existing sumcheck lemma. The source pin at the stated worst envelope retains degree sums `[50,95,76,531,603,63,104,78,52]`, total `1652/2^256`. The inherited weighting/direct-check allowance is conditionally `309/2^256`, separate from those sumchecks. These are unchanged conditional tape terms; root still owns whole-system composition, PCS premises and the noninteractive theorem. [Schedule pin](../../artifacts/prover-rate/d/tape-construction/rerun-parallel/degree.log.md)

Input length is fixed by the commission. Existing input reads select the actual input byte and force right padding and out-of-range reads to zero. Output length, ordering, padding and halted-row semantics retain their authenticated constraints. This worker leaves RAM address completeness with the RAM engineer.

## Reproduction, delivery and remaining work

Run [the native reproduction script](../../artifacts/prover-rate/d/tape-construction/rerun.sh.md) from the checked branch; it builds in a separate target directory and writes fresh gate receipts. The optional benchmark script accepts a fresh output-directory name and repeats the bounded comparison. Every failed command and corrected diagnostic is retained in the [failure ledger](../../artifacts/prover-rate/d/tape-construction/failure-ledger.json.md).

Runtime Knowledge and parent-messaging tools are absent in this materialization. Actual observed identity is native host `7830cc30fe1c`, branch `sandbox-cebffae7e3ae`; the retained assignment requests author s0:s5, predecessor Sandbox13b4. An actual Runtime actor/Sandbox receipt remains unknown. Exact proposal batches and their unsubmitted delivery status are committed to the restricted worker ref. Root must submit the final batch once and independently gate integration. Independent timing confirmation, proof-size peer review and reader review remain pending. No full-scale profiling run was launched here.
