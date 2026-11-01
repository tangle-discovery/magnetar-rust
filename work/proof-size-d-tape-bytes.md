---
kind: evidence
outcome: partial-source-accounting
evidence_artifacts: ["pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/.gitignore.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/account.py.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/analysis-host.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/analysis-run.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/analyze.py.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/after-leaves.csv.gz.b64.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/after-stages.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/before-leaves.csv.gz.b64.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/before-stages.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/checked-params.jsonl.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/inherited-e20-leaves.csv.gz.b64.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/inherited-e20-provenance.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/inherited-e20-stages.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/inherited-tape-binding.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/inherited-tape.bin.gz.b64.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/legacy-params.jsonl.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/matched-params.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/native-old-geometry.txt.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/native-old-trace.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/previous-checked-report.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/report.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/source-identity.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/compiler-unavailable.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/diagnostic-errors.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/freeze.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/geometry-e16.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/git-first-errors.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/materialization.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/model.py.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/mounts.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/publish.py.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/push-step1.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/recheck-run.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/recheck.py.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/registry-e16.csv.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/skill-application.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/source/c3-excerpts.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/source/layout.rs.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/source/memstages-excerpts.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/source/memwire256-excerpts.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/source/mosaic-excerpts.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/source/params.rs.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/source/pcs-excerpts.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/tape-e16-model.csv.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/native-e16-diagnostic.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/source/native_receipt.rs.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/fibonacci-scale.e16.elf.gz.b64.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/geometry-interface.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/geometry-interface-source.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/checkpoint-30min.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/publication-receipts.json.md"]
rerun_command: ["python3", "-c", "import pathlib,sys; p=pathlib.Path(sys.argv[1]); s=p.read_text(); code=s.split('\\n```',1)[1].split('\\n',1)[1].rsplit('\\n```',1)[0]; sys.argv=[str(p),str(p.parent)]; exec(compile(code,str(p),'exec'))", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/recheck.py.md"]
rerun_expect: "TAPE_GEOMETRY_RECHECK_PASS tape_e16_MODEL=35564 G_components=59 G_bits=455082048 opening_MODEL=523648 byte_maps=3 degraded=3"
---
# Tape byte accounting: current geometry, frozen baselines, owner pair pending

Use the registry and thresholds below to price the producer/consumer design. The actual new 2^16 BEFORE/AFTER proof, trace, stage and honest/rejection receipts remain **UNKNOWN**. Prover-rate owns those runs and production changes; this worker launched no whole prove or counter run. No size or codec improvement is claimed. Complete established security stays 0, target 120, and c309bb08b9af remains open.

At current source `017746a9ffdcb19e0018a2963940618de987879d`, T=2^16, a_ROM=6 and eight output bytes, the **DESIGN/MODEL** Tape section is 35,564 B. The 59-component G registry occupies 455,082,048 bits inside a 2^29-bit cube (536,870,912 bits), with 81,788,864 bits outside the registered components. Those are component capacity counts, not Hamming weights or measured active-cycle occupancy. The new 2^16 retired/virtual-active/halted counts await the owner's trace receipt.

The source-only map includes the currently committed virtual witness segments; it does not certify Virtual Spartan discharge or full RV64I ABI semantics. The RAM-address ABI32 versus proof30 review belongs to root's RAM engineer.

## Exact frozen BEFORE/AFTER conservation

Re-decoding the saved root-matched pair preserves **489,492 -> 504,564 B, +15,072 B entirely Mosaic**. Both use fibonacci.elf SHA256 `37cf6794f5c9a210a49362a7aaccaca5972474bfc98d4100453b72f891e65219`, seed `1e4d995c752dd3888a5f6dfabe648af6a5b40ed2fb52f046d0ce6a0d03d7c2da`, requested 8192, retired 258, padded 512 and halted 254. Their original source/binary/compiler/hardware/native-check scopes remain those in the retained checked report; original compiler-file UNKNOWN cells remain UNKNOWN. This continuation reruns byte analysis, not those native proofs.

“Inner metadata” counts each stage's u32 codec lengths, counts, identifiers, versions and flags. The requested-cycles integer is four bytes of semantic payload. Every stage also has an outer four-byte length, included in the 60-byte outer envelope. F256 payload elements are 32 B; packed F128 row elements are 16 B; roots and Merkle path nodes are 32 B.

|Stage|Before B|After B|Inner metadata B|Before payload B|After payload B|
|---|---:|---:|---:|---:|---:|
|requested_cycles|4|4|0|4|4|
|VS|8884|8884|244|8640|8640|
|registers|56216|56216|1624|54592|54592|
|RAM|81512|81512|2024|79488|79488|
|tape|27248|27248|784|26464|26464|
|scan|25784|25784|696|25088|25088|
|state|2584|2584|24|2560|2560|
|shift|5784|5784|152|5632|5632|
|store|4964|4964|132|4832|4832|
|Shout|4700|4700|156|4544|4544|
|Mosaic|271752|286824|40|271712|286784|
|Outer header + section lengths|60|60|60|0|0|
|Full proof|489492|504564||||

The before codec totals are magic 4, u32 5,936, F256 246,336, hash 32, F128 177,152 and Merkle paths 60,032 B; their sum is 489,492 B. After: magic 4, u32 5,936, F256 262,688, hash 32, F128 177,152 and paths 58,752 B sum to 504,564 B. Literal terminal-oracle disclosures add 16,448 B; changed PCS schedule/message costs net -1,376 B, leaving +15,072 B. The exact per-stage codec maps and contiguous leaves are retained separately.

The inherited 2^20 proof remains **905,332 B**, including Tape 40,316 B and Mosaic 566,152 B. Its source is `2df14394bb5985d1d5a8541a771b995ee8f378c9`, protocol-identical to inherited 3d17c0b with Tape F256 52c1519. Its seed, ELF, binary/compiler, hardware, occupancy and prior native/rejection receipts are preserved in the inherited provenance. This is a historical pre-terminal PCS opening, not a repaired-source 2^20 size result. All nine Tape degree vectors and terminal counts match the frozen current Tape source, and every inherited native G component code/dimension matches the source-derived registry. Source files layout.rs, memstages.rs and pcs.rs are byte-identical across those two sources; the PCS parameter schedule is separately current.

Retain the prior checked 128-row 457,236 -> 460,020 B (+2,784) scope from 7037f88702cf8ee0a30d7bc850c4f4c54867c5ca; it was not re-proved here. Root's attributed Tape416.35 CPU seconds at2^20, ~397.062 core microseconds/cycle for40 publicIO bytes against paper whole1.591512 budget remain attributed until the matching source/receipt arrives.

A separate native guest/geometry baseline was executed in this box, reusing checked diagnostic binary SHA256 `36514b6461b571de2b83978bab586cd029c4508c6fe3bb593cae1a2cc19d7276` from7037f887. For fibonacci-scale.e16.elf SHA256 `186a1deb7794876582f7586e2579e50138f38af2c6a3b4b81de72a9ba7178165` and seed `cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2`, requested65536, it reports46057retired/first-halt rows,19479halted rows,65536padded rows, a_ROM6, Glog29 and output7debf26cd8c94bff. The exact argv, source wrapper, old compiler/binary binding and this box's hardware are retained. This is a guest/geometry diagnostic with no proof or field-operation counters; it is separate from the owner pair.

The detailed current coordinate map is in geometry-interface.json with exact source excerpts. Tape OFF/OFFS/LF5/CL, PB8, LH, CJ, OFFW/OFFSW, EQM and OHF are cycle-low. W segment columns, register/RAM/scan address chunks and their increment word bits precede cycle coordinates. In particular, OFFW/OFFSW scan priors must remain `[r_j,q]`, while ordinary segment/increment points are `[q,r_j]`. A new event/table design must preserve its own order explicitly. The conditional source model replacing only Q8's64bits by a combined40-byte public table's512bits leaves Glog29 and its523648-byte modeled opening unchanged; no production interface or size gain is asserted.

## Source-derived 2^16 Tape section — DESIGN/MODEL

|Sumcheck|Rounds|Degree sum|F256 coefficients|F256 finals|Framing B|F256 B|Total B|
|---|---:|---:|---:|---:|---:|---:|---:|
|S1v|21|42|63|12|96|2400|2496|
|S1c|26|83|109|22|116|4192|4308|
|S1t|28|68|96|9|124|3360|3484|
|S2n|26|90|116|9|116|4000|4116|
|S3n|29|137|166|18|128|5888|6016|
|S4b|25|55|80|36|112|3712|3824|
|S4c|29|92|121|22|128|4576|4704|
|S6|25|66|91|22|112|3616|3728|
|S7|22|44|66|20|100|2752|2852|

Add 32 B for D4 and 4 B for the sumcheck count. Total: 231 rounds, degree sum 677, 170 terminal values, 35,564 B. These are static codec dimensions; proof values, validity and performance have not been measured at this new 2^16 point.

## G/PCS interface for Consumer and Ledger

Every row of registry-e16.csv gives `(component_index, code, log_len, suffix_len, suffix)`, dyadic bit volume, packed byte capacity and its exact G interval. Coordinates are LSB-first: local coordinates then the Boolean suffix. A stage claim selects a whole pinned segment or auxiliary component by `(code, point_length)`; VS segment claims use a monotone registry cursor because two Alu subcubes can have the same code and length. Preserve the complete component identity. The source excerpts include both mapping consumers.

At2^16 the group volumes are W segments191,627,264, Tape41,943,104, fetch4,194,304, registers7,340,032, RAM205,520,896 and scan4,456,448 bits. Tape's current Q8 table is only eight output bytes,64 committed bits; input32 is handled elsewhere. A proposed combined40-byte publicIO table has64 padded byte rows, log_byte_rows6, eight bit columns and40/64 active public rows; whether it enters G and its event-row/width dimensions are **UNKNOWN pending Consumer/prover contract**. No event/table dimension is invented as an implemented interface. O(T) execution binding remains required.

Even deleting every Tape and scan auxiliary component would leave408,682,496 bits, exceeding2^28 by140,247,040 bits. Thus removing just those blocks cannot halve G; adding nonnegative event/table volumes cannot change that bound. This is a design bound, not authorization to drop binding. A consumer can reduce materialization work without reducing the opening schedule.

The current G schedule at log2(packed_F128_slots)=22 is `[(16,6),(12,4)]`,149 queries, rate1/8. Its modeled evaluation argument is523,648 B: top/recursive row bytes228,864, Merkle paths162,112, folded root32, sumcheck1,536, disclosed terminal oracle131,072 and final w32. See geometry-e16.json for the computed per-level counts; the data there, not this prose, is the numeric authority.

Separate terminal payload from schedule choice: the old unsafe schedule `[(16,6),(13,3)]` models359,200 B without its terminal oracle. Adding that oracle on the same schedule gives621,344 B (+262,144); reselecting the current schedule gives523,648 B (-97,696 versus that fixed schedule), net+164,448. These are DESIGN/MODEL opening counts and do not assert any new full proof size or improvement.

The checked working step `0c973d9bff0a250616cb5f790130dd659797caa3` was pushed successfully with `git -C repo push` to configured `refs/disco/magnetar-rust-sandbox-20261101d/sandbox-e72e440ad0d6`. The original7037f887 checked work remains valid in its stated scopes. Compact batches0..2 are acknowledged; source batches3/4 returned pending receipts knowledge_record#5/#6 and were never duplicated. The30-minute checkpoint preserves exact commands/errors and the next eligible route.

## Checks, materialization and next receipt

The exact fenced-page argv below runs from the Knowledge store root. It verifies source snapshots, all31 retained native parameter choices, all59 inherited native component identities, every round/final count in the frozen Tape bytes, three full-proof leaf-map sums,2^16 registry intervals, and three malformed Tape controls. The raw full proofs were also re-decoded locally by analyze.py with nine malformed full-proof controls. A leaf-map replay checks the stored byte coverage; it does not re-run cryptographic verification.

Native sandbox `sandbox-e72e440ad0d6`, Runtime actor s2:s7, assigned profile codex/openai/gpt-6.1-sol/xhigh/subscription. All24 materialization file receipts match their mounted bytes. Canonical skills, full commission/previous/claims/all Sources and plan were read. No descendants or fleet monitoring. The analysis host is Intel i7-8700, Linux x86_64,8CPU quota,16GiB memory limit; this is not new proving hardware evidence. `rustc -Vv` failed with FileNotFoundError in this new box; exact command/error and the successful Python route are retained. No production source changed.

The requested next artifact is the prover owner's actual small frozen2^16 before/after pair: exact source/diff, compiler or UNKNOWN, binary/ELF/seed, requested/retired/virtual-active/padded counts, host/quota, full proof/public/key, stage/trace/layout receipts and honest/modified-proof/output/key/budget rejection exits. Freeze the publicIO/event/table dimensions before source mutation; then compare literal Tape payload, framing, G capacity and each induced PCS schedule independently. Never claim a win until full-byte conservation and both versions' native gates pass.

Field: zero-knowledge proof engineering. Expert moves: conserve the whole proof; preserve comparator provenance; split schedule effects from literal payload. Raw material: exact Rust source, frozen proof bytes and native receipts. Methods: byte-range parsing, dyadic registry reconstruction, exact schedule enumeration and malformed-data controls. Outside check: the executable replay must reproduce every registered count and reject malformed data; the fixed whole-system check remains separate and unpassed.

```text
Continue the Tape accounting from source and the producer owner's frozen runs. Preserve every existing binding, open gap, profile and interface. Price every byte and every component before changing the construction, label predictions DESIGN/MODEL, and accept a gain only after matched full-proof conservation and native honest/rejection gates.
```

Rerun argv: `["python3", "-c", "import pathlib,sys; p=pathlib.Path(sys.argv[1]); s=p.read_text(); code=s.split('\\n```',1)[1].split('\\n',1)[1].rsplit('\\n```',1)[0]; sys.argv=[str(p),str(p.parent)]; exec(compile(code,str(p),'exec'))", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/recheck.py.md"]`

- [.gitignore.md](../artifacts/proof-size-d/tape-bytes/.gitignore.md)
- [account.py.md](../artifacts/proof-size-d/tape-bytes/account.py.md)
- [analysis-host.json.md](../artifacts/proof-size-d/tape-bytes/analysis-host.json.md)
- [analysis-run.json.md](../artifacts/proof-size-d/tape-bytes/analysis-run.json.md)
- [analyze.py.md](../artifacts/proof-size-d/tape-bytes/analyze.py.md)
- [baseline/after-leaves.csv.gz.b64.md](../artifacts/proof-size-d/tape-bytes/baseline/after-leaves.csv.gz.b64.md)
- [baseline/after-stages.json.md](../artifacts/proof-size-d/tape-bytes/baseline/after-stages.json.md)
- [baseline/before-leaves.csv.gz.b64.md](../artifacts/proof-size-d/tape-bytes/baseline/before-leaves.csv.gz.b64.md)
- [baseline/before-stages.json.md](../artifacts/proof-size-d/tape-bytes/baseline/before-stages.json.md)
- [baseline/checked-params.jsonl.md](../artifacts/proof-size-d/tape-bytes/baseline/checked-params.jsonl.md)
- [baseline/inherited-e20-leaves.csv.gz.b64.md](../artifacts/proof-size-d/tape-bytes/baseline/inherited-e20-leaves.csv.gz.b64.md)
- [baseline/inherited-e20-provenance.json.md](../artifacts/proof-size-d/tape-bytes/baseline/inherited-e20-provenance.json.md)
- [baseline/inherited-e20-stages.json.md](../artifacts/proof-size-d/tape-bytes/baseline/inherited-e20-stages.json.md)
- [baseline/inherited-tape-binding.json.md](../artifacts/proof-size-d/tape-bytes/baseline/inherited-tape-binding.json.md)
- [baseline/inherited-tape.bin.gz.b64.md](../artifacts/proof-size-d/tape-bytes/baseline/inherited-tape.bin.gz.b64.md)
- [baseline/legacy-params.jsonl.md](../artifacts/proof-size-d/tape-bytes/baseline/legacy-params.jsonl.md)
- [baseline/matched-params.json.md](../artifacts/proof-size-d/tape-bytes/baseline/matched-params.json.md)
- [baseline/native-old-geometry.txt.md](../artifacts/proof-size-d/tape-bytes/baseline/native-old-geometry.txt.md)
- [baseline/native-old-trace.json.md](../artifacts/proof-size-d/tape-bytes/baseline/native-old-trace.json.md)
- [baseline/previous-checked-report.json.md](../artifacts/proof-size-d/tape-bytes/baseline/previous-checked-report.json.md)
- [baseline/report.json.md](../artifacts/proof-size-d/tape-bytes/baseline/report.json.md)
- [baseline/source-identity.json.md](../artifacts/proof-size-d/tape-bytes/baseline/source-identity.json.md)
- [compiler-unavailable.json.md](../artifacts/proof-size-d/tape-bytes/compiler-unavailable.json.md)
- [diagnostic-errors.json.md](../artifacts/proof-size-d/tape-bytes/diagnostic-errors.json.md)
- [freeze.json.md](../artifacts/proof-size-d/tape-bytes/freeze.json.md)
- [geometry-e16.json.md](../artifacts/proof-size-d/tape-bytes/geometry-e16.json.md)
- [git-first-errors.json.md](../artifacts/proof-size-d/tape-bytes/git-first-errors.json.md)
- [materialization.json.md](../artifacts/proof-size-d/tape-bytes/materialization.json.md)
- [model.py.md](../artifacts/proof-size-d/tape-bytes/model.py.md)
- [mounts.json.md](../artifacts/proof-size-d/tape-bytes/mounts.json.md)
- [publish.py.md](../artifacts/proof-size-d/tape-bytes/publish.py.md)
- [push-step1.json.md](../artifacts/proof-size-d/tape-bytes/push-step1.json.md)
- [recheck-run.json.md](../artifacts/proof-size-d/tape-bytes/recheck-run.json.md)
- [recheck.py.md](../artifacts/proof-size-d/tape-bytes/recheck.py.md)
- [registry-e16.csv.md](../artifacts/proof-size-d/tape-bytes/registry-e16.csv.md)
- [skill-application.json.md](../artifacts/proof-size-d/tape-bytes/skill-application.json.md)
- [source/c3-excerpts.json.md](../artifacts/proof-size-d/tape-bytes/source/c3-excerpts.json.md)
- [source/layout.rs.md](../artifacts/proof-size-d/tape-bytes/source/layout.rs.md)
- [source/memstages-excerpts.json.md](../artifacts/proof-size-d/tape-bytes/source/memstages-excerpts.json.md)
- [source/memwire256-excerpts.json.md](../artifacts/proof-size-d/tape-bytes/source/memwire256-excerpts.json.md)
- [source/mosaic-excerpts.json.md](../artifacts/proof-size-d/tape-bytes/source/mosaic-excerpts.json.md)
- [source/params.rs.md](../artifacts/proof-size-d/tape-bytes/source/params.rs.md)
- [source/pcs-excerpts.json.md](../artifacts/proof-size-d/tape-bytes/source/pcs-excerpts.json.md)
- [tape-e16-model.csv.md](../artifacts/proof-size-d/tape-bytes/tape-e16-model.csv.md)
- [native-e16-diagnostic.json](../artifacts/proof-size-d/tape-bytes/native-e16-diagnostic.json.md)
- [source/native_receipt.rs](../artifacts/proof-size-d/tape-bytes/source/native_receipt.rs.md)
- [baseline/fibonacci-scale.e16.elf.gz.b64](../artifacts/proof-size-d/tape-bytes/baseline/fibonacci-scale.e16.elf.gz.b64.md)
- [geometry-interface.json](../artifacts/proof-size-d/tape-bytes/geometry-interface.json.md)
- [geometry-interface-source.json](../artifacts/proof-size-d/tape-bytes/geometry-interface-source.json.md)
- [checkpoint-30min.json](../artifacts/proof-size-d/tape-bytes/checkpoint-30min.json.md)
- [publication-receipts.json](../artifacts/proof-size-d/tape-bytes/publication-receipts.json.md)
