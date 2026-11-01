---
kind: evidence
assessment: assessed-partial
---
# Source-bound proof anatomy — anatomy-b

**Current f1b9fcf 2^20 proof bytes remain UNKNOWN.** Waiting for prover-rate’s frozen exact-source native proof; no expensive duplicate scale prove was run. Security target120 / established0.

| Evidence | Total bytes | Mosaic bytes | Source/occupancy |
|---|---:|---:|---|
| Inherited25b | 956804 | 595112 | Legacy source/binary partly UNKNOWN; 732652 retired /1048576 rows |
| Old07 native | 905316 | 566152 | 07ebbc0, not f1b9fcf; 732652 retired /1048576 rows |
| Current native small | 537860 | 287016 | f1b9fcf production source; 3141 retired /4096 rows |
| Current native2^20 | UNKNOWN | UNKNOWN | Awaiting frozen prover-rate proof |

The [first exact ledger](../../artifacts/proof-size/b/anatomy/first-ledger.md) gives complete per-stage/per-codec tables for both inherited proofs, including Twist. Full disjoint span ledgers and8 negative accounting controls per proof are retained under ledger25b, ledger07 and current-e12. All three conserve every byte without overlap; controls reject truncation, appended bytes, malformed section lengths, missing/duplicated leaves, overlap, gaps and blank counts. These diagnostics do not establish proof soundness.

## Current small native ledger

Wire widths describe serialization only. Historical32-byte slots must not be mistaken for full F256 arithmetic support.

| Stage | Payload offset | Bytes | u32 | 32-byte slots | F128 | Root hashes | Merkle paths |
|---|---:|---:|---:|---:|---:|---:|---:|
| requested_cycles | 20 | 4 | 4 | 0 | 0 | 0 | 0 |
| VS | 28 | 9676 | 268 | 9408 | 0 | 0 | 0 |
| registers | 9708 | 67220 | 1876 | 65344 | 0 | 0 | 0 |
| RAM | 76932 | 91520 | 2240 | 89280 | 0 | 0 | 0 |
| tape | 168456 | 30796 | 892 | 29888 | 16 | 0 | 0 |
| scan | 199256 | 30704 | 816 | 29888 | 0 | 0 | 0 |
| state | 229964 | 3064 | 24 | 3040 | 0 | 0 | 0 |
| shift | 233032 | 6372 | 164 | 6208 | 0 | 0 | 0 |
| store | 239408 | 5936 | 144 | 5792 | 0 | 0 | 0 |
| Shout | 245348 | 5492 | 180 | 5312 | 0 | 0 | 0 |
| Mosaic | 250844 | 287016 | 40 | 35456 | 177152 | 32 | 74336 |
| Separate header and length framing | | 60 | | | | | |
| Total | | 537860 | | | | | |

The matched07 small proof and fresh f1b9fcf small proof are byte-identical:537860→537860 B, delta0, SHA256`c814ceea8978fadc031e39bfd3579e969c49a7d37ad163f02dab96bc50176cc0`. This is a reproduced baseline, not a candidate gain. No production code or parameter changed in this worker. Experimental singlejointPCS31042d0/02f274e remains production-unintegrated:457220→535308 B is a78088 B size cost.

## Exact binding and native checks

Production source is`f1b9fcf3122136e84f94ad21f80607b042316412`. The branch started at50fa9a1 with only staffing/review changes over f1b9fcf; every production src hash was checked against f1b9fcf after the runs. The old07 crypto codecs and active protocol files are identical to f1b9fcf, but no old proof is relabelled current. [Codec authority](../../artifacts/proof-size/b/anatomy/codec-authority.json.md) points to full frozen C3/Twist/state/router/PCS/parameter and native-control source snapshots. Root alone owns C3 integration; this worker only added a read-only geometry example.

[Native receipt](../../artifacts/proof-size/b/anatomy/native-receipt.json.md) binds all commands, native ELF hashes, Rust1.90.0 compiler, guest ELF and exact seed. Current small ELF SHA256`3d3727e60154b38aaa11100f93490174b7a432b75428041c3be1a75db225621d`; scalee20 ELF SHA256`a69fac2dd6cc0b9afe9d6d70dce7931f7ccad2f6e97852b6286ba3b46ee0ce66`; seed`c760a9e86a9af79306f3344b25c720e0811ec1fd4b8383fa424c2663d44c872e`. Frozen native current prover`0d4dce130aed3e6bc4f615bee8b9081a6d5835468fab57560f3b76bcb0f59243`; verifier`a9c9e919886741e514314d7aa7986a66177fc57f407fbe536fa1ba4ccf3aec0d`.

Runtime/native/provider/model: Runtime coordination + native Codex / OpenAI / gpt-6.1-sol / xhigh, subscription declared in mounted profile. Actual local tools are functions.exec→exec_command/apply_patch and Runtime knowledge_read/resolve/search/record/read_journal. Sandbox branch`runs/magnetar-rust-sandbox-20261101b/sandbox-dd1ee9f52f8e`, container`d60448c4e396`; Runtime worker id UNKNOWN. Hardware: AMD EPYC-Genoa,8CPU quota, cpuset0-15, online0-7,16GiB cgroup memory. Dollar cost UNKNOWN.

Executed checks: locked offline optimized release build;7 genuine Twist/state/router high-limb binding and malformed-codec tests; native honest verification plus34 rejection controls (36 calls, including honest and alternate-key preprocessing); native selfcheck14pass/0fail/0skip; current-binding invalid-relation/current-prefix rejection;34FIPS guest-output cases. Current verifier also accepts the frozen old07 e20 proof. The native verifier receives only VK/proof/public/cycle ceiling. No OS read-denial jail or security certificate is claimed.

A fresh current e20 geometry-only run confirms732652 active/retired instructions and315924 halted padding rows in1048576 rows, matching output`675a5699197c6c8f`. The small trace has3141 active/retired and955 halted rows in4096. The trace tool does not produce a proof. Selfcheck’s2^20 requested budget uses a short standard guest and took4.15s for the entire script; it is not the scale proof being awaited.

## Assessment and next decision

This is useful checked partial evidence. Exact original25b generator binary/source, original shell command and per-run host identity remain partly UNKNOWN; the inherited binding receipt preserves each missing field. Do not infer missing identities from the containing tag. Original07 timing was contaminated and lacked RSS, so no stage or paper performance result is claimed. Diagnostic source/tool hashes and all setup failures/resolutions are preserved; no unresolved local build/native failure remains.

Rerun locally: `python3 artifacts/proof-size/b/anatomy/recheck.py`. Expected: `ANATOMY_B_RECHECK_PASS inherited25b=956804 old07=905316 current_e12=537860 current_e20=UNKNOWN`. To rerun native controls after the locked offline build, run `python3 artifacts/proof-size/b/anatomy/native.py`; it only proves the small workload and runs native gates. Knowledge pages preserve full new source and frozen data; knowledge-index.json and recheck.py materialize and hash-check the page payloads.

Next decision: consume prover-rate’s frozen f1b9fcf e20 proof, verify source/binary/ELF/seed/command/hardware bindings, then publish its exact stage/codec ledger and native honest/rejection results before any size candidate. Construction/parameter gaps still gate tuning. Deadline is an operator check-in, not a stop.

Publication status at this check-in: full-artifact Knowledge write and two smaller retries returned HTTP502; source and trace early writes are deferred under knowledge_record#4/#5, split batch0 under#7. Publication is not yet acknowledged. Full checked work and exact errors are preserved locally and on the configured worker ref; resume at the next Runtime wake and drain receipts before retrying existing page IDs. This is a tool-publication blocker, not a failed native measurement.
