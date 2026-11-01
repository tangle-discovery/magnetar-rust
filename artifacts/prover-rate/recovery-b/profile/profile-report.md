---
kind: evidence
---
# Exact current-release TRUEe20 profile

Native source78ae09dd3286bb623dd6389ac119350f58335773, frozen detached worktree. This is a new completed native measurement, separate from old07ebbc0/controller52081 (still UNKNOWN and unobserved). No source repairs. Whole-system security remains0bits, manifest0, S149/rho1/8.

Start2026-11-01T04:01:49Z; supervisor final2026-11-01T04:09:50Z. Own sandbox sandbox-33d3a096dec7, hostname7b9468f77fc5, AMD EPYC-Genoa, quota8CPU, cpuset0-15, memory16GiB. Rust1.90.0/LLVM20.1.8, releaseopt3/thinLTO/4codegen/panicabort. Exact build: cargo build --release --offline --locked.

End-to-end native CLI: wall476.853835484s; childCPU2047.936239s; wait4lifetimepeak6846404KiB (6.5292396545GiB); averagebusyparallelism4.294683374. SamplerCPU12.423342418s is separate. Peak observed threads17; this is not busy parallelism. 23287samples, CPUtick0.01s, nominal20ms sampling plus event snapshots. Sampledpeak6846816KiB and wait4peak6846404KiB are different kernel observations; neither is relabelled as exact stagepeak.

Trace1048576rows,732652retired/active,315924halted; occupancy69.8711395264%. Bound ELF SHA256a69fac2dd6cc0b9afe9d6d70dce7931f7ccad2f6e97852b6286ba3b46ee0ce66. Seed prescription and requested-hash discrepancy are retained in seed-resolution.json. Native bound seed SHA2565839d51368fb6e82de43e3279a40cdd915b3f6fe79dce5d6e76b8a9fce054272; output7f511615282440b6; proof905316bytes; VK155bytes.

Wall intervals use external marker arrivals. ChildCPU is aggregate process thread ticks except the final wait4 reconciliation. StageRSS values below are sampled current-RSS lower bounds. Parents include their children; sum siblings within a parent, never parents and children together. Printed C3/Spartan/PCS deltas have different clocks and are not summed. Full hierarchy has87second-level windows plus nested PCS event windows.

| Stage | Wall s | ChildCPU s | Busy parallelism | RSS lower bound KiB | Paper construction / source work |
|---|---:|---:|---:|---:|---|
| guest_exec | 0.172347 | 0.140000 | 0.812 | 129956 | guest execution/trace construction outside proof-only stopwatch; retired RV64I instructions and padded micro rows |
| build_vs | 10.834202 | 10.830000 | 1.000 | 749964 | dual SIMD R1CS shares one witness; paper5.1; rows * witness columns; sparse binary/field relation nonzeros |
| prepare_pcs | 27.692161 | 75.800000 | 2.737 | 6846816 | Mosaic packs direct+auxiliary segments before first challenge; virtual segments uncommitted; paper5.2,5.5step1; components; logical/packed bits; packed F128 slots |
| prove_vs | 84.508396 | 627.880000 | 7.430 | 2885704 | two lockstep outer reductions, six terminal batch, shared inner, per-segment consistency; paper4.3,5.3; T; two relation nonzero counts; logT instance rounds + row rounds |
| twist_regs | 41.784256 | 97.760000 | 2.340 | 3425460 | BinaryTwist one-hot register addresses and increments consume virtual values; paper4.4,5.5step3; T; address-bit domain6, split2, two reads/one write |
| twist_ram | 62.533245 | 221.170000 | 3.537 | 3441132 | BinaryTwist mutable RAM and increments; paper4.4,5.5step4; T; address-bit domain27, split3, one read/one write |
| tape | 74.502366 | 407.260000 | 5.466 | 4820408 | public-input/output consistency; no separate paper tape timing row; T; input32bytes/output8bytes; tape components source geometry |
| scan | 17.600943 | 43.700000 | 2.483 | 3335540 | I/O consistency implementation step; no separate paper stopwatch; T; synthetic2-cell link |
| state | 3.565596 | 3.570000 | 1.001 | 2918532 | fetch/decode/execute adjacency and public boundaries; paper5.1 next MLE/lemma5; T; state width a_rom+33; adjacency and boundary binding |
| shift | 18.090424 | 71.730000 | 3.965 | 3013388 | BinaryRouter shift outputs consume VS claim and reduce to source/selector claims; paper5.4; T;64bit source words; routing selectors |
| store | 41.599814 | 41.590000 | 1.000 | 5201796 | BinaryRouter subword store consumes RAM increment claim; paper5.4; T; four width cases;three low address bits |
| shout | 54.965631 | 308.450000 | 5.612 | 4806044 | BinaryShout lookup and exact-one refinement, consuming bytecode/register-index/selectors; paper4.4,5.5step6; T;ROM address bits6;one-hot support |
| assemble | 0.041377 | 0.050000 | 1.208 | 2835932 | lift all remaining claims and batch into one evaluation; paper5.2,5.5step7; source claim/component geometry; actual claim count UNKNOWN |
| pcs | 38.753594 | 137.760000 | 3.555 | 3087852 | Mosaic batch+ring switching+one Ligerito evaluation; paper5.2; packed F128 slots;S149;rho1/8;source-derived dims |
| rom_open | 0.063656 | 0.080000 | 1.257 | 610432 | current separate preprocessed ROM evaluation; literal-one-total-evaluation gap stays open; ROM key/table geometry |
| ram0_open | 0.021939 | 0.030000 | 1.367 | 611444 | current separate preprocessed RAM0 evaluation; literal-one-total-evaluation gap stays open; initial memory key/table geometry |
| serialize | 0.000634 | 0.000000 | 0.000 | 611652 | canonical proof encoding; no paper separate timing row; actual proof bytes UNKNOWN pending proof completion |
| cli_tail_selfverify_io | 0.123253 | 0.136239 | 1.105 | 610996 | outside paper proving-only stopwatch; native internal verification/file writes |

Logical work:4096witnesscolumns;4294967296witnessbits;59Mosaiccomponents;8589934592packedbits;67108864packedF128slots. These are source geometry, not measured multiplication/addition counts. Exact arithmetic operation counts remainUNKNOWN.

Paper ePrint2026/2423 revised2026-10-15: mounted source text SHA25696825dd7fd017cdd318bc16cf2d162020ab4cee288f03e9ed7a859c1b369be07. Table3rounded Fibonacci rate at2^20 is7.54Mcycles/s, giving1048576/7540000=0.1390684350132626s by arithmetic. This is derived from a rounded rate, not an observed paper stopwatch. Paper hardware:12M4Max performance cores/128GiB; paperoccupancy>=98.8%, proof-only timing and120bit configuration differ. Paper per-stageCPU/RSS stopwatches remainUNKNOWN. No controlled speedup or paper-parity claim follows.

Fresh native gates: separate honest verification accepts; modifiedproof/publicoutput/publicinput/cross-programkey/exact-request-budget all reject. check_delivered.py independently recomputes the packet with the unchanged846d1ee ruler and executes frozen verifier controls on delivered files. CurrentbindingPASS; selfcheck14/0/0; FIPS34/0. SMALL TRUEe12 originalcalibrate accepted realdata and rejected50degradedcontrols; independentcode accepted actualaccounting and rejected9degradedpackets. No outside-person soundness review or120bit certificate is claimed.

The extra originalcalibrate --target-log20 invocation is preserved as a failed test configuration: its small_trace_relabelled_e20 mutator rewrites e20 to e20 and therefore makes no degradation. The required e12calibration passed. No checker or measurement source was edited to conceal this.

Rerun from repo: python3 artifacts/prover-rate/recovery-b/profile/check_delivered.py --profile artifacts/prover-rate/recovery-b/profile
Expected: CURRENT_RELEASE_PROFILE_DELIVERED_PASS. This recomputes accounting and runs honest+5rejection verification; it never starts a second proof. Cold proof rerun: frozen78ae09d exact offline build, driver freeze, calibrated driver e20 in a fresh output directory; existing incomplete or complete launch paths refuse duplicate proof. Frozen executables also persist in frozen-native-binaries.tar.gz.

Integration: artifacts-only patch against exactbase78ae09dd3286bb623dd6389ac119350f58335773; no c3.rs/shared primitive changes. Root may fetch this worker disco ref and integrate; no candidate or promotion requested. Raw native/final/meta/events/samples, full commands and hashes, smallpositive/negative data, checkpoints0through8, failed routes, source cost model and code are retained.
