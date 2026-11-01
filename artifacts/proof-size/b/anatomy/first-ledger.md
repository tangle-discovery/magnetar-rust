---
kind: evidence
---
# First exact ledger — anatomy-b

Current f1b9fcf 2^20 proof bytes = **UNKNOWN**. No expensive scale proof was duplicated. Waiting for prover-rate’s exact frozen proof. Target120 / established0.

Runtime check-in: Codex / OpenAI / gpt-6.1-sol / xhigh, subscription as declared by mounted profile; sandbox branch sandbox-dd1ee9f52f8e, container d60448c4e396. Actual tools used: functions.exec -> exec_command and Runtime knowledge_read/resolve/record/read_journal. Worker Runtime id is UNKNOWN. See runtime-checkin.json.

Original25b is 956,804 B (934.37890625 KiB), including 595,112 B Mosaic. Artifact-containing tag is15903c122ea2470887e2bf9f04aaa49e5b93c0f7; exact original generator source/binary/hardware/command remain partly UNKNOWN per inherited-v6-binding.json. Matching known files does not recover a missing original binary identity.

Old07 is 905,316 B (884.09765625 KiB), including566,152 B Mosaic. Source07ebbc0c94480111f20731ffa7e6434ba0b340ff, evidence commitcdf39b7e42f06819c571f10281d85aff9b4f20c3. Frozen prover SHA256c43059073679e04165f01579979971dc8d5ec4cb3790f49a4b64c9a2539af662. Native e20 command/ELF/seed/hardware are retained verbatim in inherited07/receipt.json. This is inherited evidence, not f1b9fcf proof bytes.

Real current f1b9fcf native trace occupancy was rerun without proving:1,048,576 padded rows,732,652 active/retired RV64I,315,924 halted rows; output675a5699197c6c8f. This matches the old07 trace receipt but does not change its source identity.

## 25b: exact nonoverlapping payload and codec ledger

All byte spans are half-open and contiguous; codec columns below count wire widths, not arithmetic challenge support. A32-byte F256 slot in the historical proof may carry only F128 support.

| Stage | Payload offset | Bytes | u32 | 32-byte field slots | F128 | Root hashes | Merkle paths |
|---|---:|---:|---:|---:|---:|---:|---:|
| VS | 20 | 12216 | 344 | 11872 | 0 | 0 | 0 |
| registers | 12240 | 96560 | 2544 | 94016 | 0 | 0 | 0 |
| RAM | 108804 | 118204 | 2812 | 115392 | 0 | 0 | 0 |
| tape | 227012 | 51800 | 1352 | 50432 | 16 | 0 | 0 |
| scan | 278816 | 43820 | 1132 | 42688 | 0 | 0 | 0 |
| state | 322640 | 2344 | 8 | 2336 | 0 | 0 | 0 |
| shift | 324988 | 7936 | 192 | 7744 | 0 | 0 | 0 |
| store | 332928 | 8524 | 172 | 8352 | 0 | 0 | 0 |
| Shout | 341456 | 20232 | 648 | 19584 | 0 | 0 | 0 |
| Mosaic | 361692 | 595112 | 40 | 38336 | 253440 | 96 | 303200 |
| Separate frame | 0 and length words | 56 | | | | | |
| Total | | 956804 | | | | | |

Calibration: known-good parses; all8 negative controls reject. Full ledger has4483 individual disjoint spans. See ledger25b/ledger.json and calibration.json.

## 07: exact nonoverlapping payload and codec ledger

All byte spans are half-open and contiguous; codec columns below count wire widths, not arithmetic challenge support. A32-byte F256 slot in the historical proof may carry only F128 support.

| Stage | Payload offset | Bytes | u32 | 32-byte field slots | F128 | Root hashes | Merkle paths |
|---|---:|---:|---:|---:|---:|---:|---:|
| requested_cycles | 20 | 4 | 4 | 0 | 0 | 0 | 0 |
| VS | 28 | 11788 | 332 | 11456 | 0 | 0 | 0 |
| registers | 11820 | 96564 | 2548 | 94016 | 0 | 0 | 0 |
| RAM | 108388 | 118208 | 2816 | 115392 | 0 | 0 | 0 |
| tape | 226600 | 40300 | 1180 | 39104 | 16 | 0 | 0 |
| scan | 266904 | 43824 | 1136 | 42688 | 0 | 0 | 0 |
| state | 310732 | 4344 | 24 | 4320 | 0 | 0 | 0 |
| shift | 315080 | 7940 | 196 | 7744 | 0 | 0 | 0 |
| store | 323024 | 8528 | 176 | 8352 | 0 | 0 | 0 |
| Shout | 331556 | 7604 | 244 | 7360 | 0 | 0 | 0 |
| Mosaic | 339164 | 566152 | 40 | 38016 | 329728 | 64 | 198304 |
| Separate frame | 0 and length words | 60 | | | | | |
| Total | | 905316 | | | | | |

Calibration: known-good parses; all8 negative controls reject. Full ledger has4211 individual disjoint spans. See ledger07/ledger.json and calibration.json.

## Assessment and next decision

No candidate tuning or integration occurred. The experimental singlejointPCS31042d0/02f274e is production-unintegrated and increased a small proof457,220→535,308 B (+78,088 B), a size cost. No gain is claimed.

Locked offline release build passed after repairing environment setup: Rust1.90.0 installation, PATH to the preconfigured cargo cache, and disabling an absent sccache wrapper. Exact errors and resolutions are in failures.json. Native small proof/control/selfcheck/FIPS work is in progress.

Rerun each diagnostic ledger: `python3 artifacts/proof-size/b/anatomy/ledger.py --proof artifacts/proof-size/b/anatomy/inherited07/proof.bin --vk artifacts/proof-size/b/anatomy/inherited07/vk.bin --out artifacts/proof-size/b/anatomy/recheck07`. Add`--legacy` and use`benches/v6/run/fibonacci-scale.e20/{proof,vk}.bin` for25b. Expected`LEDGER_PASS`; all8 calibration rows must say rejected=true.

Next: publish exact small-native current ledger and checks; then consume prover-rate frozen f1b9fcf e20 artifact. Required construction/security gaps still gate tuning.
