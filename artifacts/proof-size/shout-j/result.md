---
kind: result
evidence_artifacts: ["pages/magnetar-rust-sandbox/artifacts/proof-size/shout-j/rerun.py.md", "pages/magnetar-rust-sandbox/artifacts/proof-size/shout-j/isolated-receipt.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size/shout-j/legacy-falsifier.log.md", "pages/magnetar-rust-sandbox/artifacts/proof-size/shout-j/focused.log.md"]
rerun_command: ["python3", "-c", "from pathlib import Path; p=Path(\"pages/magnetar-rust-sandbox/artifacts/proof-size/shout-j/rerun.py.md\"); exec(compile(p.read_text().split(\"```python\\n\",1)[1].rsplit(\"```\",1)[0],str(p),\"exec\"))"]
rerun_expect: "SHOUT_J_REPAIR_REPRODUCED baseline=462812/9796 repaired=457188/4172 delta=-5624"
review_pdf_sources: [{"url":"https://www.microsoft.com/en-us/research/wp-content/uploads/2026/10/magnetar-1.pdf","page":22},{"url":"https://www.microsoft.com/en-us/research/wp-content/uploads/2026/10/magnetar-1.pdf","page":23}]
---
# BinaryShout repair: measured local outcome

Integrate the Shout repair while preserving its current commitment discharge. Exact-one sufficiency: CONDITIONAL on Boolean OHF committed before full F256 challenges, the source collision identity, nonzero alpha0 and every returned OHF/PC/fetch/ROM claim bound to that same witness. Whole-system120-bit acceptance remains open; target120 and manifest0 stay.

The legacy multihot witness passed all six actual sumchecks and independent committed-table evaluation. The repaired source-refinement and direct lookup consumers reject it. Five focused tests pass, including zero/even/odd multihot, bad metadata/address, high limbs, malformed support/framing and split-witness commitment controls. Offline locked release builds and selfcheck14/14 with zero skips pass. A clean isolated clone reproduced both exact pushed source refs, honest native acceptance and modified-proof rejection. See [rerun](rerun.py.md), [receipt](isolated-receipt.json.md), [legacy falsifier](legacy-falsifier.log.md), [focused controls](focused.log.md) and [selfcheck](selfcheck.log.md).

| Measured quantity | Legacy | Repaired | Change |
|---|---:|---:|---:|
| Shout bytes | 9796 | 4172 | -5624 |
| Whole proof bytes | 462812 | 457188 | -5624 |
| Other nine section lengths | equal | equal | 0 |

Exact formulas: B_old=1356+564n+432a+200w+100p and B_new=924+264n+100a+100w. Measured n7/a6/w8/p3, requested4096 cycles, actual padded T128; seed bytes00..1f, fibonacci ELF SHA25637cf6794f5c9a210a49362a7aaccaca5972474bfc98d4100453b72f891e65219. AMD EPYC-Genoa x86_64,8-CPU quota,16GiB, Rust1.90.0. Peak RSS/CPU time: UNKNOWN. This is a short-trace diagnostic. Inputs, exact commands and binary/proof hashes are in the [clean receipt](isolated-receipt.json.md).

Apply commits45a8a1b (Shout extraction and reproduced falsifier),416b854 (single coherent repair), then dbc9507 (clean-source evidence). Branch runs/magnetar-rust-sandbox-20261031j/sandbox-6dcfd5d4f385, published under refs/disco/magnetar-rust-sandbox-20261031j/sandbox-6dcfd5d4f385. Worker magnetar-rust-sandbox-20261031j:s1:s2; sandbox sandbox-6dcfd5d4f385. No c3.rs changes. The extraction replaces only the old Shout region with one include. The repair reuses the existing F256, shared compact engine, transcript, MLEs and codecs. PF/Fy/Ry are eliminated, and terminals directly name committed tables.

The theorem and all assumptions/exclusions are in [theorem](theorem.md). The mounted controlling Magnetar text is revision2026-10-15,§4.4 pp21–25. The [Microsoft PDF](https://www.microsoft.com/en-us/research/wp-content/uploads/2026/10/magnetar-1.pdf#page=22) prints October5; version identity is qualified. Original [Twist/Shout author PDF](https://people.cs.georgetown.edu/jthaler/TwistShout.pdf#page=39) supplies the original one-hot framework. This outcome covers the active d=1 relation. General d, removal of committed virtual segments, whole-system PCS/ROM/QROM composition, paper-scale performance and independent root integration remain outside the measured outcome.

Publication receipts are pending. Code and measurement refs are pushed; Knowledge persistence must be acknowledged before final structured submission. Root owns integration, external review, unrelated paths and reader-facing cold-reader acceptance. Render audit: UNKNOWN because Chromium is absent. No whole-system SOLVED claim is made.
