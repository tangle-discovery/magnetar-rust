---
kind: process
---
# Reproduce from the restricted checked worker ref

Run from repo with Rust/Cargo1.99.1 on PATH; this Sandbox used /nix/profile/bin without installing anything. Check source hashes in validity.json. No active profile binary may be rebuilt: finish it or use a separate checkout and target directory first. Native control script freezes immutable CLI copies before profiling.

```sh
env -u RUSTC_WRAPPER cargo build --release --offline --locked
bash scripts/selfcheck.sh
python3 scripts/check-current-binding.py --out artifacts/prover-rate/d/virtual/fresh-binding
cargo test -p mspartan --release --offline --locked
python3 artifacts/prover-rate/d/virtual/check-store-native.py --program guests/wide/w-store-parity.elf --out artifacts/prover-rate/d/virtual/fresh-wide
bash artifacts/prover-rate/d/virtual/run-native-store.sh artifacts/prover-rate/d/virtual/fresh-wide guests/wide/w-store-parity.elf
```

Then invoke the produced `native-store --verify-lower INPUT VK PROOF PUBLIC` from an empty directory, using absolute paths to fresh-wide's native-store, input.bin, vk.bin, proof.bin, public.json. The lower-vs/lower-pcs/lower-consumers sidecars must sit beside proof.bin. Expected stdout: PROGRAM_FREE_LOWER_VERIFY_PASS covered=3 residual_leaves=9 established_bits=0. The exact-C3 replay prints C3_V4_EXACT_STORE_REPLAY_PASS; the authenticated zero-value scenario prints PARTIAL_UNCOMMITTED_PCS_PASS; the full registry prints FULL_VIRTUAL_COVERAGE=MissingConsumer(0).

The evidence archive contains exact final inputs, VK/proof/public, the standalone store payload, lower VS/PCS/consumer sidecars, final native command logs and receipts, gates and earlier failures. Its xz file is supplied as base64 in one Knowledge code page. Decode it, then extract from repo; it recreates artifacts/prover-rate/d/virtual/continuation/ paths. Compiled binaries are excluded and rebuilt from checked source. Archived modified proof/public cases are reproducible from the supplied control script; no executable installs are required.

The proposed root C3 patch adds verifier-owned store routing to the complete registry and a residual-claim adapter. It passes git apply --check against40cb0bb's C3 file and is compiled by inclusion in the native driver. It deliberately does not activate the new codec, commitment policy or stage-claim migration in production C3. Root owns those integrations, shared terminal/PCS interfaces and independent remeasurement.
