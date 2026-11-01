---
kind: check
---
# Recheck the exact VS construction

Use a fresh checkout of the checked worker source in its own Sandbox. The frozen original source is86f390bf07225840b4fa70e6985431fddb2fab26; the final engine source is2b79912c. The native bench has a fixed transcript and verifies its proof plus four high-half rejection controls. The paired runner clears all MAGNETAR instrumentation flags, fixes eight threads, runs a warm-up for each binary and three alternating serial pairs, and compares every VS proof byte and full point/value claim byte. Its mismatched-geometry canary must reject.

Reconstruct the original libraries in an isolated target, then compile the SAME current bench source against each version:

```bash
git worktree add --detach work/prover-rate-d/virtual/engine-s6/recheck-original 86f390bf07225840b4fa70e6985431fddb2fab26
env -u RUSTC_WRAPPER CARGO_TARGET_DIR="$PWD/work/prover-rate-d/virtual/engine-s6/recheck-original-target" cargo build --release --offline --locked --manifest-path work/prover-rate-d/virtual/engine-s6/recheck-original/Cargo.toml
bash artifacts/prover-rate/d/virtual/engine-s6/compile-bench.sh work/prover-rate-d/virtual/engine-s6/recheck-original-target artifacts/prover-rate/d/virtual/engine-s6/bench-baseline
env -u RUSTC_WRAPPER cargo build --release --offline --locked
bash artifacts/prover-rate/d/virtual/engine-s6/compile-bench.sh target artifacts/prover-rate/d/virtual/engine-s6/bench-candidate
python3 artifacts/prover-rate/d/virtual/engine-s6/paired-vs.py --out artifacts/prover-rate/d/virtual/engine-s6/recheck-fresh --pairs 3
```

Require MATCHED_VS_BYTES_AND_CLAIMS_PASS pairs=3. Timing is measured rather than required to beat a typed answer. Report the actual host, variance and proof/claim hashes; an independent matched rerun is required before crediting a gain. The observed allocation was65536 padded rows,46057 retired and nonhalted virtual rows,4096 witness columns. VS bytes10732;28 exact claims. This is not a whole-prover rate, a paper-scale run or an independent performance result.

The source gates executed on the final engine are:

```bash
env -u RUSTC_WRAPPER cargo build --release --offline --locked
bash scripts/selfcheck.sh
python3 scripts/check-current-binding.py --out artifacts/prover-rate/d/virtual/engine-s6/recheck-binding-fresh
env -u RUSTC_WRAPPER cargo test --release --offline --locked --workspace
python3 artifacts/prover-rate/d/virtual/check-store-native.py --out artifacts/prover-rate/d/virtual/engine-s6/recheck-native-fresh --program guests/wide/w-store-parity.elf
bash artifacts/prover-rate/d/virtual/advance/run-native-projection.sh artifacts/prover-rate/d/virtual/engine-s6/recheck-native-fresh guests/wide/w-store-parity.elf
artifacts/prover-rate/d/virtual/engine-s6/recheck-native-fresh/native-projection --verify-lower artifacts/prover-rate/d/virtual/engine-s6/recheck-native-fresh/input.bin artifacts/prover-rate/d/virtual/engine-s6/recheck-native-fresh/vk.bin artifacts/prover-rate/d/virtual/engine-s6/recheck-native-fresh/proof.bin artifacts/prover-rate/d/virtual/engine-s6/recheck-native-fresh/public.json
```

Require selfcheck14/14; current-binding PASS; workspace594 passed/2existing ignored; all six consumers, all14 changed residual values and all5 changed new component labels/points rejected; program-free lower verification PASS. The full store-sweep C3 proof remains byte-identical835768B, sha256631d1a057a4fe999dc50542ca2e9230f9757b05d512db2f2ca9c8eb7637b6135. The store's source ELF and seed match the preserved original artifacts. Root retains C3/PCS activation and must rerun its jointPCS integration gates after merging. All required gaps, fullbits0 and address semantics limits remain unchanged.
