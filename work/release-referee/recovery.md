---
kind: check
evidence_artifacts: ["pages/magnetar-rust-sandbox/work/release-referee/artifacts/native-packet-00.json.md", "pages/magnetar-rust-sandbox/work/release-referee/artifacts/native-packet-01.json.md", "pages/magnetar-rust-sandbox/work/release-referee/artifacts/native-packet-02.json.md", "pages/magnetar-rust-sandbox/work/release-referee/artifacts/native-packet-03.json.md", "pages/magnetar-rust-sandbox/work/release-referee/artifacts/native-packet-04.json.md", "pages/magnetar-rust-sandbox/work/release-referee/artifacts/native-packet-05.json.md", "pages/magnetar-rust-sandbox/work/release-referee/artifacts/native-packet-06.json.md", "pages/magnetar-rust-sandbox/work/release-referee/artifacts/native-packet-07.json.md", "pages/magnetar-rust-sandbox/work/release-referee/artifacts/native-packet-08.json.md", "pages/magnetar-rust-sandbox/work/release-referee/artifacts/native-packet-09.json.md", "pages/magnetar-rust-sandbox/work/release-referee/artifacts/native-packet-10.json.md", "pages/magnetar-rust-sandbox/work/release-referee/artifacts/native-packet-11.json.md", "pages/magnetar-rust-sandbox/work/release-referee/artifacts/native-packet-12.json.md", "pages/magnetar-rust-sandbox/work/release-referee/artifacts/native-packet-13.json.md", "pages/magnetar-rust-sandbox/work/release-referee/artifacts/native-packet-14.json.md", "pages/magnetar-rust-sandbox/work/release-referee/artifacts/index.json.md", "pages/magnetar-rust-sandbox/work/release-referee/artifacts/recheck.py.md", "pages/magnetar-rust-sandbox/work/release-referee/artifacts/remote-packet-recheck.log.md"]
rerun_command: ["python3", "-c", "from pathlib import Path; exec(Path(\"pages/magnetar-rust-sandbox/work/release-referee/artifacts/recheck.py.md\").read_text().split(\"```python\\n\",1)[1].rsplit(\"```\",1)[0])"]
rerun_expect: "PUBLISHED_CORRECTIVE_PACKET_RECHECK_PASS"
---
# Corrective referee checkpoint

`source=6c5daabe27353457379e5f03f3e2cee51cad00fb; checks=23; result=PASS; overall_security=UNKNOWN`

The strict retired-instruction ceiling and the pre-challenge C3 witness commitment pass this independent corrective audit. This is an assessed partial checkpoint, with no full-release acceptance or120-bit security certification. Recovered retained state, published native evidence and pushed `de9857e6fa1f4b34bfd35abde846203656aca7f3` before experiments. The interrupted predecessor failed through provisioning/driver timeout, not an assessed scientific failure. Its earlier cycle counterexample, RAM findings and native proofs remain preserved in [the earlier assessment](assessment.md).

The frozen target is root integration `6c5daabe27353457379e5f03f3e2cee51cad00fb`, which applies the requested `6e3ea41` on strict-budget `799cc9c`. All three patch files match6e3ea41 byte for byte. The execution checkout `1e725dc9ae74a604947a9436164c6de7f5dbc210` adds audit tools/notes only; its implementation/build/vendor/guest diff against6c5daab is empty. [Source binding](corrective/source-binding.json.md) and [binary hashes](corrective/source.json.md) pin both identities. This leaf did not spawn, monitor, change Rust/checks/parameters/gaps, or create a release candidate.

| Gate | Observed result |
|---|---|
| cargo build --release --offline --locked | exit0;38.021s wall,243.494s CPU |
| cargo test --release --offline --locked | exit0;513 passed,0 failed,2 ignored;408.906s wall,1681.583s CPU |
| python3 scripts/check-cycle-budget.py |23 native scenarios pass |
| python3 work/prover-rate/check_precommit.py --out work/release-referee/precommit-check |11 native commands pass; fresh Fibonacci output matches independent arithmetic |
| Independent Landlock verifier scenarios |21/21 expected outcomes:4 accepts,17 rejects |
| Evidence assessor calibration |4/4 degraded inputs reject |

The independent generator emits an eight-retired-instruction RV64I program whose output is2a. Prove at N0,1,7 rejects without proof/public artifacts; N8 and9 accept with identical proof bytes. Jailed verification rejects N0,1,7 and accepts N8,9,1048576 and4294967295. The supplied cycle suite additionally checks a six-retired-instruction program with virtual expansion beyond six rows, exactly-at-budget halting, nonhalting rejection and forged counters. This distinguishes the public retired ceiling from padding and micro-execution length.

Every jailed run actively confirms denied reads of all448 `.elf` paths present under this repository at the jail-probe inventory, including generated fixtures, delivered guests and retained audit ELFs. Landlock allows only the copied verifier/key/proof/public directory and system loader/libraries. No guest ELF is present there. Honest key/proof sizes are155B/410844B. All named proof/public/key mutations reject: changed commitment root, VS message, retired count downward/upward, padded log length, truncation, appended bytes, public program/input/output, key byte, cross-key and cross-key with matching public identity. A retained proof from the old transcript domain also rejects. Root or retired-header mutation fails with `vs verify: RoundSumMismatch` before PCS verification. Old-domain proofs must be regenerated.

The [source audit](corrective/source-audit.md) traces deterministic tape, Shout, memory one-hot and increment builders to the later stage tables. None takes a transcript or challenge. C3 prepares the complete packed witness and commitment before VS, absorbs the canonical key/counters/input/output/root prefix, and eventually consumes the same privately owned `PreparedPcs` table and encoded matrix. The later comparison checks layout; table correspondence is supported by source inspection and sampled honest scenarios, not a universal proof of all programs.

All40 claim regimes, including36 required claims, remain inventoried without external settlement. Full VS round/terminal Fiat–Shamir absorption, live K128 versus F256 ledger mismatch, RAM cell0/address-width completeness, guest compatibility with the4096 ceiling, independent-reference settlement, full composed security/hash-model review and paper-scale performance remain open. The prefix correction addresses the narrow commit-order mismatch; it does not close those claims. Inherited dispute `c309bb08b9af` remains OPEN. `gaps.json`, `CHECK-DISPUTE.md`, canonical skills and release records were preserved unchanged.

Hardware is Intel Core i7-8700@3.20GHz,12 affinity CPUs,8 CPU-equivalent cgroup quota and16GiB memory. [Hardware](corrective/hardware.json.md) records raw identity.33 parent/native command receipts total452.213s summed wall and1930.471s CPU, with maximum wait4 RSS4846628KiB. This maximum includes waited descendants and is not a sum of simultaneous RSS. Child scenario commands have their own native logs. Tests/probes partly overlapped; these numbers are correctness-audit costs, not paper performance or a cross-machine gain. Model/subscription monetary cost is UNKNOWN; the assignment declares gpt-6.1-sol/xhigh/subscription, with no effective billing receipt exposed.

Rust1.91.1 was absent from the recovered box. Initial setup inherited an unwritable CARGO_HOME and failed; explicit home-scoped Cargo/Rustup caches succeeded. Setup logs retain the exact error. The optional skill-run-log executable is absent, and its exact failure is recorded. Neither resolved setup issue prevented the native audit. No task-blocking tool failure remains.

Live rerun from this worker branch in repo/ with Rust1.91.1 installed:

```sh
python3 work/release-referee/corrective.py --phase build
python3 work/release-referee/corrective.py --phase probes
python3 work/release-referee/assess_corrective.py
python3 work/release-referee/assess_corrective.py --calibrate
```

The assessor prints `CORRECTIVE_EVIDENCE_ASSESSED` and rejects missing receipts, nonfinite costs, false rejection receipts and omitted jail denials. This audits recorded native outcomes; the unchanged outside gate still owns scientific release acceptance. Native logs/inputs/proofs/source/hardware are published in15 bounded packet pages containing258 files, plus the source code pages. The archive is1,337,552B and omits only the rebuilt host verifier binary and downloaded Rust setup installer; their hash/setup receipts remain. [Artifact index](artifacts/index.json.md), [delivered guest inputs](artifacts/delivered-inputs.json.md), [local packet replay](artifacts/packet-recheck.log.md), [fresh remote packet replay](artifacts/remote-packet-recheck.log.md) and [publication acknowledgements](publication/receipts.json.md) make the checkpoint reviewable. All17 packet/index/runner pages were freshly read back from Knowledge into a second directory, hashed/extracted and assessed there; the replay printed `PUBLISHED_CORRECTIVE_PACKET_RECHECK_PASS`. Native evidence was committed and pushed immediately at `dfed8ab`; the final evidence packet follows on the same permitted worker ref. No new native experiment was needed after the passing checks.


Packet-only recheck runs from the Knowledge store root containing the published pages. It validates all archive/file digests and assesses the saved native evidence; it does not rerun the native prover:

```python
from pathlib import Path
exec(Path("pages/magnetar-rust-sandbox/work/release-referee/artifacts/recheck.py.md").read_text().split("```python\n", 1)[1].rsplit("```", 1)[0])
```

Next decision: root can use the scoped strict-budget/precommit result while preserving every remaining required gap, repairing full transcript/F256/RAM semantics and obtaining the unchanged external claim verdict. No promotion or security-bit conclusion is authorized by this leaf's tests.
