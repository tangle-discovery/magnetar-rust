---
kind: evidence
---
# Independent codec audit of the lead's retained large proof

Native decoding confirms905316 total bytes and7604 Shout bytes in the proof retained by lead evidence commit3d52ff3. SHA25679c2bb96fe57eaad3ff5596f9f8dcdbe64c21f9e35af2771415d1fd7d88d3048 matches the receipt. This worker did not run the large prover or independently verify the combined proof. Honest acceptance and14 modified cryptographic rejection results remain lead observations.

Actual worker magnetar-rust-sandbox-20261031j:s1:s5; admitted box sandbox-3c57169dd8d3; branch runs/magnetar-rust-sandbox-20261031j/sandbox-3c57169dd8d3. The initial15-minute state check-in is already stored. Preserve this branch; no further other-box access was attempted. Current source mapping remains45a8a1b→88c411a,416b854→c30a09a on464ca04, with focused regression b8ea0a0. The independent decoder implementation is commit19c5d9e.

## Executed observation

The decoder uses the existing shared mprove C3, Vk, Shout and ScProof codecs. Exact C3 and Shout decode/re-encode equality passes. Three malformed Shout framing controls reject. There is no independent field, transcript or PCS implementation here. Native compile and decode wall time was0.647s; CPU/peakRSS for this tiny decoder are UNKNOWN. Its rlib, source and binary digests and exact argv are retained in the [independent receipt](lead-large-codec/independent-receipt.json.md).

| Decoded item | Observed |
|---|---:|
| Requested cycles / padded T / retired |1048576 /1048576 /732652|
| Geometry n / a / w |20 /6 /8|
| Collision rounds / coefficients / finals |20 /100 /7|
| Lookup rounds / coefficients / finals |34 /102 /21|
| Collision / lookup SC bytes |3512 /4080|
| Shout count and length framing |12|
| Shout total |7604|
| Nonzero encoded high limbs |169|
| Mosaic outer payload |566152|

All numbers above come from the [native decode output](lead-large-codec/decode.stdout.md) or receipt. The native key supplies a6 and w8; w is log2 padded metadata-bit lanes. It is not the paper's number of value columns. The byte formula924+264n+100(a+w) gives7604 because the decoder checked the exact two-SC round degrees and terminal inventories. This is a codec check, not a soundness certificate.

The legacy formula gives17128 at n20/a6/w8/p3. Here that before-count is formula-derived and matches the lead's observation; no new large baseline proof was measured. The Shout-only difference is-9524. Adding the lead's six field tags+24 and strict requested-budget frame+8 gives-9492. The lead's before total914808 and after905316, G opening517548, ROM29196 and RAM019404 are lead observations; source9a12003 is still unavailable locally. We do not infer binary verification from these counts.

## Source and ruler premises

The lead's formal GF(2) script was read. It manipulates exponent tuples in a polynomial ring, not Boolean-point evaluation in GF(2). Its278 supports are exactly the width0..3 counts2+4+16+256. Its124 odd multihot rows are4+120 at widths2 and3. That finite symbolic coverage is internally consistent and deliberately excludes a universal proof, extension-field sampling and committed-evaluation binding. The arbitrary-width proof is the minimum-Hamming-distance face argument in the [source audit](audit.md).

The lead's earlier Python codec script assumes ten sections beginning at byte16. It cannot be applied unchanged to the current strict eleven-section format containing the requested-budget section. This independent decoder uses the repaired native c3_from_bytes and checks the actual frame before Shout decoding. No acceptance criterion or source format was relaxed.

At this geometry the same conservative public-coin ledger gives18/(q-2)+189/q, q=2^256, about207/q. A fixed bad Boolean row is chosen from the same early extracted witness before challenges, so this argument needs no union over T rows. If that fixed-witness premise fails, the argument cannot be applied. Common-commitment extraction, virtual consumers, other reductions, batching/ring switching, PCS and the exact ROM/QROM transformation remain excluded. Collision-terminal absorption still occurs only at later PCS claims after lookup draws; the root's exact noninteractive theorem must justify that ordering or frame it explicitly. No passing complete-proof counterexample is claimed from the ordering observation.

## Rerun and toolchain correction

From repo, after the already-checked Rust1.90 release build:

```sh
env -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER PATH=/opt/cache/cargo/bin:$PATH python3 artifacts/proof-size/shout-current-j/check-lead-large.py --repo . --out artifacts/proof-size/shout-current-j/lead-large-codec-rerun
```

Use a fresh output directory to preserve prior bytes. Expected stdout: LEAD_LARGE_NATIVE_CODEC_PASS. The script fetches no network resources; it reads the committed lead proof/key/seed/public/receipt with git show. [Runner](check-lead-large.py.md), [native decoder](decode-lead-large.rs.md), [output](lead-large-codec.log.md), [independent receipt](lead-large-codec/independent-receipt.json.md). The large proof is already retained on the lead ref and was not copied into a new release or rerun.

/nix/profile/bin/rustc and cargo1.99.1 were preinstalled outside the initial PATH. The earlier Rust1.90 install was unnecessary for tool availability. It was already installed when the latest steer arrived and is reused here to link the existing1.90 rlib; no further installation occurred. Both toolchain versions were actually executed for identity, and the decoder receipt records1.90.

Target120 and manifest0 remain. Knowledge publication#1 is acknowledged:87 pages including the source audit and state. Binary archive publication#2 is pending and has not been retried. The passing first-screen reader artifact remains byte-identical; this is a linked technical evidence addendum, not a new whole-system recommendation.
