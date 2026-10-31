---
kind: evidence
---
# Exact current-release2^20 stage profile

Source:948144a; profile2^20:complete; proof-verification:accepted.

**Unsafe-baseline diagnostic; security_bits=0.** No protocol or build-setting changes and no speed tuning. Required whole-system soundness gaps remain open. This worker owns this report and its artifacts; parent owns canonical work/prover-rate/stage-profile.md.

Exact native prover CLI: **1723.690486s wall, 2753.411219s CPU, 6,846,236KiB lifetime peak RSS** (6.529GiB). Proof **914,808B**, key **155B**. Separate key-only native verifier accepted: **125.240ms wall, 80.990ms CPU**. Output matches146525-step wrapping Fibonacci: `7f511615282440b6`.

TraceT=1,048,576; **732,652 actual nonhalt rows / retired instructions**, first halted index732,652, halted tail315,924. Fill69.8711%. This execution exceeds2^19 and requires the2^20 bucket; it is not1,048,576 retired instructions. Total-CLI rates: padded608.332rows/s; retired425.048instructions/s; application85.007steps/s. These are total CLI scope, not paper proof-generation scope.

## Stage observations

Wall uses external stderr marker arrivals. CPU uses process-wide tick deltas at those arrivals; RSS uses maximum current-RSS samples within each interval. The final tail lacks an exact /proc endpoint. Work counts are decoded protocol objects or source geometry, not executed arithmetic/hardware counters. RSS includes retained state from earlier stages.

|Stage ending at marker|Wall s|CPU s sampled|CPU/wall sampled|RSS KiB sampled peak|Threads max sampled|Work units|
|---|---:|---:|---:|---:|---:|---|
|launch_preprocess_guest_exec|0.264|0.170|0.644|156080|9|732,652 executed rows; preprocessing included|
|build_vs|25.976|22.460|0.865|750684|1|512MiB witness;18,999 matrix entries|
|prepare_pcs|124.211|195.580|1.575|6846796|17|1GiB packedG;59 components|
|prove_vs|635.179|1092.920|1.721|2885748|9|2x33 outer +13 inner rounds|
|twist_regs|53.812|52.380|0.973|3146624|9|21 sumchecks;492 rounds|
|twist_ram|103.504|108.350|1.047|3260564|9|18 sumchecks;576 rounds|
|tape|390.711|645.310|1.652|4820060|18|9 sumchecks;267 rounds|
|scan|18.923|23.850|1.260|3032992|9|10 sumchecks;208 rounds|
|state|3.859|3.510|0.910|2884664|9|20 state +20 continuity rounds|
|shift|21.381|37.890|1.772|2938000|17|41 sumcheck rounds|
|store|27.234|25.410|0.933|4169288|9|32 sumcheck rounds|
|shout|153.337|261.970|1.708|3805292|19|6 sumchecks;143 rounds|
|assemble|0.096|0.080|0.830|2878796|9|Claim assembly; exact operation count unavailable|
|pcs|164.713|283.230|1.720|3162332|17|33 batch +25 ringswitch +20 PCS rounds|
|rom_open|0.149|0.090|0.603|931028|17|14 batch +6 ringswitch +1 PCS rounds|
|ram0_open|0.066|0.020|0.301|610384|15|13 batch +5 ringswitch +0 PCS rounds|
|serialize|0.000|0.000|0.000|610384|9|PCS/opening wire encoding; final C3 encoding follows|
|encode_then_selfverify_parse|0.179|0.120|0.669|610388|9|Remaining C3 encoding + internal verifier parse|
|v_verify_vs|0.014|0.010|0.725|85716|9|Decode/check matching proof objects; exact operation count unavailable|
|v_twist_regs|0.003|0.000|0.000|85716|9|21 sumchecks;492 rounds|
|v_twist_ram|0.002|0.000|0.000|85716|9|18 sumchecks;576 rounds|
|v_tape|0.004|0.010|2.586|85716|9|9 sumchecks;267 rounds|
|v_scan|0.000|0.000|0.000|85716|9|10 sumchecks;208 rounds|
|v_state|0.003|0.000|0.000|85716|9|20 state +20 continuity rounds|
|v_shift|0.000|0.000|0.000|85716|9|41 sumcheck rounds|
|v_store|0.001|0.000|0.000|85716|9|32 sumcheck rounds|
|v_shout|0.001|0.000|0.000|85716|9|6 sumchecks;143 rounds|
|v_assemble|0.002|0.000|0.000|85724|9|Claim assembly; exact operation count unavailable|
|v_pcs_decode|0.001|0.000|0.000|85724|9|Decode/check matching proof objects; exact operation count unavailable|
|v_pcs|0.039|0.030|0.777|85724|9|33 batch +25 ringswitch +20 PCS rounds|
|v_rom_open|0.009|0.010|1.072|85724|9|14 batch +6 ringswitch +1 PCS rounds|
|v_ram0_open|0.005|0.000|0.000|unknown|2|13 batch +5 ringswitch +0 PCS rounds|
|tail_output_io_exit|0.012|unknown|unknown|unknown|unknown|Output writes/exit; exact stage counters unavailable|

VS plus tape consume1025.890s (59.52% of CLI wall). The external post-trace bracket from build_vs to serialize is1697.177s. It excludes final C3 section/outer encoding after serialize and cannot be called an exact match to the paper's proof-generation boundary.

Lifetime CPU/wall=1.5974; maximum extant threads19. Extant threads are not active cores. 74,425 /proc samples, nominal20ms; actual median gap21.803ms, maximum gap94.119ms. CPU tick rate100Hz. Continuous stage-only RSS peaks and exact per-stage CPU boundaries are unknown. `wait4` provides lifetime OS-accounted CPU and peak RSS, separately from samples.

Top-level intervals partition CLI wall. C3 and mspartan have separate timing statics; their printed deltas overlap and must not be indiscriminately summed. Substage intervals and all raw observations are in [stage-summary](artifacts/stage-summary.json.md). MAGNETAR_TIMING=1 and MAGNETAR_RSS=1 enable existing diagnostic printing/reads. Single run, no warm-up/median claim; observer and sampler overhead are not subtracted.

## Paper costs and representation

Mounted Magnetar2026/2423 Table3 Fibonacci7.54Mcycles/s at2^20 implies0.139068s proof generation;8.73M at2^22 implies0.480447s. Table2 at2^22 gives1,454,419Fibonacci steps/s proving and1,326,305end-to-end, with maxima across workloads of599KiB proof,13ms verifier and6GiB RSS. Paper machine:12M4Max performance cores/128GiB;median3after1warm-up;120bit configuration. These scopes differ from this source's CLI/self-verification,69.87%trace fill and0established bits. **No cross-machine speedup is claimed.** Full15-workload arithmetic is in [paper-costs](artifacts/paper-costs.json.md).

Tables2/3 do not supply per-stage CPU, RSS, time or achieved parallelism. [Per-stage construction models](paper-stage-models.json.md) retain the available asymptotic costs: SIMD O(q*nnz+q*m), fixed-width memory/router linearT work, one packed mosaic commitment/batching/ring-switch/evaluation. The public PDF was inaccessible through the web tool; wording/version binds the mounted text SHA, with PDF bytes/rendered pages unverified.

Tape for8output bytes:13auxiliary components hold671,088,704logical bits in**83,886,096B (80MiB+16B)**. FourT-length K tables plus an8T carry table hold**192MiB**; packedW tape is16MiB. C3 clones another80MiB+16B auxiliary payload into PCS preparation. BitTab rounds to128bit words: Q8 has64logical bits but16storage bytes, correcting the initial8byte undercount retained in the legacy geometry output. Counts exclude Vec/Arc/allocator overhead and compact scratch. Logical S2/S3 cubes2^30/2^33 do not mean dense enumeration; [actual emission support](artifacts/tape-support.json.md) and [representation counts](artifacts/representation.json.md) separate the two. No representation change is proposed here.

Virtual Spartan base relations have4,288/30union rows and18,999total sparse entries. Source-loop model gives4,527,746,850instance-pair/union-row visits and19later original-witness scans (19,922,944row visits). These are modeled loop cardinalities, not exact operation counters; source branches and other scans remain outside this model.

## Identity and checks

Source948144a2d4f84455742c330318a9c770932569dc; source tree64f193122928227ae63838b8293f76bc4ecd5270. Source/protocol/vendor/guest/build diff is empty. Host660f150e0f54:Intel i7-8700@3.20GHz; cpu.max800000/100000(8CPU quota), cpuset/affinity0–11, lscpu reports online0–7/offline8–11;16GiB memory cap. No exclusive-core reservation is established. Exact raw hardware/quota receipt is retained rather than normalizing these views.

Rust1.90.0(1159e78c4), opt-level3, thinLTO, codegen-units4, panic abort; no RUSTFLAGS/thread tuning. Initial missing cargo and missing sccache failures are preserved; local toolchain was installed and absent RUSTC_WRAPPER unset. Offline locked build passed. Native selfcheck14/14passed,0failed,0skipped;17byte flips/wrong output/cross-key rejected. Current-prefix adaptive65-edit polynomial rejects at RoundSumMismatch, invalid0*0=1rejects, fresh honest control accepts. These are correctness controls, not a120bit certificate.

|Artifact|SHA-256|
|---|---|
|target/release/magnetar-preprocess|f6eaf45c3db8a9d5f411e515e4408bb2c4001a32af25753d8cc5258574ea8278|
|target/release/magnetar-prove|f0a15d597dffa03d54cb6d34c8d9c7d8d250f49a9274fd4d316262613efa8fa0|
|target/release/magnetar-verify|310ccbf4324d6fbac90a70a70ff62025ec1725937585f2cb26ea737b09efd431|
|guests/scale/bin/fibonacci-scale.e20.elf|a69fac2dd6cc0b9afe9d6d70dce7931f7ccad2f6e97852b6286ba3b46ee0ce66|
|work/prover-rate/profile/artifacts/input.bin|5839d51368fb6e82de43e3279a40cdd915b3f6fe79dce5d6e76b8a9fce054272|
|Cargo.lock|bc936d08ca93be31d8f51a22cbc74108e9bf346d1ddfc562a84985b17a870851|
|proof.bin|dc5276b124c8f1b13ded3300055dc52e7dab35b19ce5c3df4d627cdaf56b944d|

Exact argv, working directory, timestamps and environment: [commands](artifacts/commands.json.md), [provenance](artifacts/provenance.json.md), per-process meta.json in the transport capsule. [Completed file hashes](artifacts/completed.json.md), [decoded proof work](artifacts/proof-work.json.md), [native controls](artifacts/current-binding/receipt.json.md), and the [raw capsule manifest](artifacts/capsule-manifest.json.md) preserve source-to-output binding.

## Inherited evidence and limits

Inherited handoff reports9a945f6 on i9-9900K/8CPU quota/16GiB:625.462636s wall,2705.859327CPU-s,6215484KiB peak RSS,912812B proof,155B key. Its full original profile page/raw receipt is unavailable in visible Knowledge/mounts. The pending repaired9882a679/i7 run is also **UNAVAILABLE**: only its pending declaration, binarye2470b85…, inputcdbacda… and ELFa69fac2d… were recoverable. Neither is silently treated as this948144a run.

Historical rc3 Cargo source is opt-level3. The1.216→4.482s verify series belongs to2026-10-20, not a bound22a rc3 run; its quadrupling ratio3.685855 gives true-doubling1.919858. Native binary/precise host binding is missing. About1000x remains a historical diagnosis without an exactrc3 source/input/hardware receipt. Referee disputec309bb08b9af remains open.

## Rerun

From the repository root, with Rust1.90.0 available:

```sh
cargo build --release --offline --locked
GUEST_ELF="$PWD/guests/fibonacci.elf" bash scripts/selfcheck.sh
bash work/prover-rate/profile/run-profile.sh
python3 work/prover-rate/profile/summarize.py
python3 work/prover-rate/profile/representation.py
python3 work/prover-rate/profile/paper-costs.py
python3 work/prover-rate/profile/check-packet.py --canaries
```

Runner output directories must be fresh; preserve the existing packet and choose a fresh copy for reruns. Diagnostic Rust compilation commands are in commands.json/diagnostics.sh. Packet check must print `PACKET_CANARIES_REJECTED=8/8` and `EXACT_E20_PACKET_CONSISTENT`; it recomputes consistency from raw data and refuses failed/native-short-trace/NaN/missing-stage/stale-source canaries. Native verifier acceptance is a separate executed gate. Root independently integrates/rechecks; no release or promotion is performed by this worker.
