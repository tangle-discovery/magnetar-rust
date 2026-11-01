---
kind: process
---
# Upstream integration and resume

No c3.rs integration patch is required for this diagnostic: its source was not
edited. Do not cherry-pick a protocol change from this branch. Reuse the worker
artifact scripts and evidence only. Source crates tree5d2d91df2d477e4d01d315a6305221d5fec6fdd4
is exactly07ebbc0; baseline native binary hashes are in frozen.json.

The live proof is controlled by exec session52081 in sandbox-013829f7b9bd;
launch.json binds exact argv, native-j sampler, source/harness commit, seed
and ELF. Leave it alive across turns. No timeout is installed. Root owns
monitoring; this leaf takes no repeated progress samples outside the instrument.
The single launch-snapshot is an immutable publication cut, not completion.
Only e20/native/final.json marks native child settlement. Driver then runs
separate native verification, independent Fibonacci-output/trace checks,
strict accounting and proof/output/budget rejection scenarios. It writes
completed.json only after all pass. Root should consume those files after
settlement and rerun the frozen independent accounting:

```sh
python3 artifacts/prover-rate/profile-a/account.py \
  artifacts/prover-rate/profile-a/e20/native \
  --trace artifacts/prover-rate/profile-a/e20/trace.json \
  --source 6e5ec50aa4d02299b94e7d81ef445f4eaf82992e --target-log 20
```

Native-j metadata reports harness commit6e5ec50. The native release binaries
were compiled before that artifacts-only commit from protocol source07ebbc0;
frozen.json, per-file source SHA256s and matching crates-tree hashes bind this
distinction. No cross-host speedup follows from the new measurement.

After settlement: freeze proof/public/verifier output bytes and raw log/samples
as Knowledge pages, independently recompute stage accounting, append the measured
stage table beside model-ledger.json's source-work/paper-model cells, commit/push
the working step with configured git push, then report through profile-a.md.
Do not replace the literal pending line until a verified final receipt exists.
Sampled per-stage RSS is a lower bound, stage CPU is tick-resolution, marker
arrival wall includes pipe/scheduling delay, and wait4 RSS is lifetime only.
The emitted final/accounting status is parsed as data and independently checked;
the native child is never given a target timing verdict.

Any later root release needs its own exact native build/identity/controls and
new distinct run directory. This diagnostic stays bound to07ebbc0. Source
soundness premises remain open; established security0. No tuning or release
promotion is justified by this profile. c309bb08b9af remains unresolved.
