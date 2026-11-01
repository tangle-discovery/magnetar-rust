---
kind: evidence
---
# Binding A — assessed local repairs

binding=UNKNOWN pending native current-source controls

Actual sandbox sandbox-c31e444c6334; branch
runs/magnetar-rust-sandbox-20261101a/sandbox-c31e444c6334; initial HEAD
39fdd9c2f77948503d97e964a5120aff705c698d, requested 07ebbc0 is an ancestor.

The literal binding line is retained as the registration marker. Local controls
are now assessed PASS; hidden acceptance and full-system soundness remain UNKNOWN.
Assessed source5a9d3d1; production repairs4be2541; ruler repair8cbe802. Published
ref: refs/disco/magnetar-rust-sandbox-20261101a/sandbox-c31e444c6334.

Native before controls reproduced13 mismatches out of34: malformed/ambiguous
public objects and0/1/31-byte inputs accepted; compact valid JSON and an escaped
field key rejected. The complete JSON parser now rejects duplicate keys (including
escaped aliases), malformed envelopes and trailing data, and accepts valid JSON
whitespace/order/escapes/metadata. The prover requires exactly32 input bytes.
The identical native controls pass34/34 after repair, with normal nonzero exits
required for rejection. No c3.rs/shared field/hash/transcript/PCS edit.

The Geth report validator also accepted a missing case and a substituted duplicate
case before repair. Its exact72-seed multiset is now required, preserving the
intentional identical all-ones boundary inputs. Both degraded reports now reject;
the unchanged honest72-case receipt still passes. No new Geth execution claimed.

|Control|Observed result|Evidence|
|---|---|---|
|Locked offline release|PASS Rust1.90.0|[build](../../artifacts/verify-growth/binding-a/assessed-build.log.md)|
|Public ABI/key/canonical wire|34/34 PASS; before13 mismatches|[native receipt](../../artifacts/verify-growth/binding-a/native-assessed/receipt.json.md)|
|Current message/invalid relation|PASS; modified proof rejected|[binding](../../artifacts/verify-growth/binding-a/current-binding.log.md)|
|Exact budget|23 commands,6 prove cases PASS; N-1 reject/N accept; changed request+flag reject|[budget](../../artifacts/verify-growth/binding-a/strict-budget.log.md)|
|Architectural budget|6 boundary observations PASS|[architectural](../../artifacts/verify-growth/binding-a/architectural-budget.log.md)|
|Independent JSON grammar|1037 cases,0 mismatches|[JSON](../../artifacts/verify-growth/binding-a/json-differential-rerun.log.md)|
|Native selfcheck|14 PASS/0 FAIL/0 SKIP|[selfcheck](../../artifacts/verify-growth/binding-a/selfcheck.log.md)|
|RV64I crate tests|80 PASS|[mvm](../../artifacts/verify-growth/binding-a/mvm-tests.log.md)|
|Wire tests|3 PASS|[wire](../../artifacts/verify-growth/binding-a/wire-tests.log.md)|
|Retained reference replay|667 comparisons/617 native executions PASS|[reference](../../artifacts/verify-growth/binding-a/reference-replay.log.md)|
|Geth ruler|honest72 accepted;2 degraded matrices rejected|[ruler](../../artifacts/verify-growth/binding-a/evm-ruler-after.log.md)|

VK155 bytes. Verifier argv receives only VK/proof/public/cycles; its cwd contains
no guest ELF in the34 public controls. This is not an OS read-denial jail. Exact
Fibonacci output agrees with the mandatory function on seed
000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f.
Controls include wrong input/output/program, cross-key, cycle mismatch and
trailing/truncated/version/section-length proof encodings and malformed keys.
The required32-byte ABI describes the input seed; outputs retain exact workload
lengths (Fibonacci8 bytes, other workloads as commissioned).

The667 comparisons reuse105 Jolt,72 Geth and490 QEMU guest/generated-ISA
outputs. All15 current delivered ELFs match retained hashes; current rvrun
outputs agree. Retirement counts also agree on595 Jolt/QEMU observations.
The external executors were NOT rerun here. Prior referee defects (x0, word
sign extension/decoding, LUI/AUIPC and wrapped load addresses) were read before
replay; corrected evidence is separate from the frozen ruler. Hidden interpreter
agreement remains UNKNOWN. Geth's commissioned invalid-jump failure and adapter
qualifications remain as documented. Two hash guests'4096 fits and true-trace
verifier growth belong to other owners; no acceptance/speed claim for them.

[Provenance](../../artifacts/verify-growth/binding-a/provenance.json.md) binds
source/snapshots, native binaries, ELFs, exact seed, argv, Rust version,
CPU/quota/cpuset/memory and canonical input/skill hashes. The initial build
failed127 (Cargo absent); pinned Rust1.90.0 installation unblocked it. Failed
diagnostic compile and exact blockers are preserved. report_blocked for
exec_command returned unknown-tool. skill-run-log was absent; this is the retained
be-ambitious PARTIAL process record. Offline self-contained build is preserved.

Rerun from repo root, with new output directories:

```sh
RUSTC_WRAPPER= cargo build --release --offline --locked
python3 artifacts/verify-growth/binding-a/check-native.py --phase after --out artifacts/verify-growth/binding-a/recheck-native
python3 artifacts/verify-growth/budget-j/check-budget.py --phase after --bins target/release --out artifacts/verify-growth/binding-a/recheck-budget
python3 scripts/check-current-binding.py --out artifacts/verify-growth/binding-a/recheck-binding
python3 artifacts/verify-growth/binding-a/check-json.py --out artifacts/verify-growth/binding-a/recheck-json
python3 artifacts/verify-growth/binding-a/check-evm-ruler.py --phase after
python3 artifacts/verify-growth/binding-a/replay-references.py --out artifacts/verify-growth/binding-a/recheck-reference
RUSTC_WRAPPER= bash scripts/selfcheck.sh
```

[Repair patch](../../artifacts/verify-growth/binding-a/repair.patch.md) and
[registration](../../artifacts/verify-growth/binding-a/PLAN.md) are retained.
Raw proofs/keys/ELFs/logs and source snapshots are in the lossless
[capsule index](../../artifacts/verify-growth/binding-a/evidence/index.json.md)
and [unpacker](../../artifacts/verify-growth/binding-a/unpack-evidence.py.md).
Root integration/outside acceptance and
whole-system120-bit proof are pending. Remain available through releases;
operator controls the deadline.
