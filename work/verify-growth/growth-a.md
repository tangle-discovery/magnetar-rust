growth=UNKNOWN pending paired true traces

# Growth A — first check-in

Kind: evidence. Validity: unassessed; no new speed claim.

Actual sandbox sandbox-990aee1cd701; branch runs/magnetar-rust-sandbox-20261101a/sandbox-990aee1cd701; start07ebbc0c94480111f20731ffa7e6434ba0b340ff.

First experiment: exact `cargo build --release --offline --locked` failed exit127 because cargo was absent from shell PATH. Receipt: [build.log](../../artifacts/verify-growth/growth-a/build.log.md), [initial-host.json](../../artifacts/verify-growth/growth-a/initial-host.json.md). Repair underway: locate preinstalled toolchain/cache before any install.

Hypothesis: current tensor Route A gives <=8x verifier growth on honest traces that actually execute to 2^12 and 2^20 rows. Rival: old ratios measure halted padding, changed source or different hardware. Decisive artifact: paired source/input/ELF/binary/host-bound proofs, retired-count receipts, native honest accepts and byte-flip/wrong-output/cross-program/cycle rejection controls.

Field: zero-knowledge proof engineering. Expert moves: reproduce before redesign; audit retired counts independently of requested padding; bind all measured artifacts. Raw sources: mounted commission/claims/previous/paper, 07ebbc0, run-a, inherited RouteA receipts. Methods: offline locked release, native selfcheck/current-binding, deterministic seed, process and warm timings, wait4 CPU/RSS, cgroup quota receipts. Outside pass line remains <=8x at 2^12->2^20, program-free verifier, VK<=4096 bytes, honest accepts and rejection controls. Protocol/security gaps block speed tuning; diagnostics and correctness repairs proceed.

```text
Reproduce exact07ebbc0 on paired honest true traces with exact native artifact and retired-count receipts. Run the fixed selfcheck and current-binding scripts and native controls. Classify partial, invalid or reproduced evidence explicitly; preserve historical22a RouteA tensor-basis source/input/machine caveats and historical11.51x without treating either as this measurement. Measure before redesign, forward c3.rs correctness changes as root patches.
```

Inherited22a rc4 2adaf6dbf3970e26cab0708dea9020fa56364544 carries RouteA tensor basis; public correctness established then, paper-scale and full scientific acceptance unqualified. RouteA warm ladder reports fibonacci1.14x, stream-copy1.11x at 2^12->2^20, seed c8b59506d55185f43f8e46451f43e8adbf4439df7102a668a35f37edbc6af222; these are historical, source/input/machine caveats retained. Prior rc2 hidden11.51x remains historical. Full-system120-bit security remains unestablished.

Next: repair local tool discovery, measure first e12 true trace, persist native output immediately; then run e20 and controls. No shared primitive or c3.rs edits. Root alone monitors; operator controls deadline; remain active through releases.

Second check-in: local toolchain repaired, exact locked offline release PASS on rustc1.90.0. No implementation source changed from07ebbc0. Native exact guest count PASS: requested/first-halt=4096/4096 and1048576/1048576. Architectural snapshots hashed in [retired-count.log](../../artifacts/verify-growth/growth-a/retired-count.log.md). Each micro-trace adds one row:4097 and1048577 live virtual rows; commitment pads to8192 and2097152. Both architectural guests remain live until their final requested row. Exact source is the common [generator](../../artifacts/verify-growth/growth-a/make-exact-guest.py.md), changing only constant loop bound; seed held fixed. This diagnostic guest is distinct from the15manifest workload expansion.

Build host quota:8CPU equivalents (cpu.max800000/100000), affinity0–15, memory cap16GiB. Hardware, quota and original failed build preserved in initial-host.json; no cross-machine speedup claimed. Toolchain repair does not change locked dependency versions or release profile. Runtime report_blocked could not reprobe harness-native exec_command (unknown-tool); actual execution continued independently. Honest proof generation and current-binding controls in progress.

Third check-in: native current-binding PASS (honest accepts, modified polynomial rejected at VS RoundSumMismatch, invalid0*0=1 rejected); selfcheck PASS=14 FAIL=0 SKIP=0. Selfcheck’s fibonacci halts early and its64->59ms result is padded-only, excluded from true-trace growth. Exact e12 proof emitted/retired4096,16.168s process wall,564616KiB RSS; e20 prove is running. Source/binary hashes and every argv/seed saved incrementally in paired/proofs-receipt.json, including live state if interrupted. Diagnostic helper binary hashes saved; helpers regenerate from captured source/argv.

Current assessed status: PARTIAL, paired growth UNKNOWN. No canonical implementation changes (`git diff07ebbc0 -- crates Cargo.toml Cargo.lock magnetar.json` empty); source and native binary identities are in paired/proofs-receipt.json. Current work commits:2d2db72 baseline failure;1e867c9 native exact fixtures;61e7d50 honest e12 and controls;cbfae78 artifact cleanup. Configured publication ref is refs/disco/magnetar-rust-sandbox-20261101a/sandbox-990aee1cd701.

OS denial pilot: the actual e12 guest read returns EACCES under Landlock, then the honest verifier accepts using only a155-byte VK, proof and public JSON in its allowed directory. System runtime libraries and /proc,/sys,/dev metadata remain readable. Full paired denial, timing and rejection controls are registered in run-pair.py; not yet executed. Timing removes proof-stage diagnostic logging; primary measure will be seven interleaved fresh-process wall samples after one warmup each, with warm in-process compute timings reported separately.

Recheck after e20 proof finishes: `python3 artifacts/verify-growth/growth-a/run-pair.py --phase verify`. Proof runner is the already-active `--phase proofs` process; do not duplicate its expensive e20 work. Resume from incremental paired/proofs-receipt.json and pair-proof-driver.log. Exact fixture/retired and all completed immutable output pages are recorded in Knowledge. Binary pages marked base64-gzip decode by base64 then gzip; sha256 receipts bind the original bytes. A2.17M-character bulk publication and its exact-argument report_blocked call returned HTTP502; smaller batches repaired publication.

Next decision: wait for exact e20 emission, run paired native verifier/rejection controls, record measured ratio against fixed<=8x bar and limitations. No speed tuning while protocol/security gate is open. Operator controls deadline; remain active through releases and end turns to wait.
