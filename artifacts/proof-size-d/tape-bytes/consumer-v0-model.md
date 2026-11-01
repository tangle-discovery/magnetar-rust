---
kind: evidence
outcome: DESIGN-MODEL-consumer-v0-pricing
evidence_artifacts: ["pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/consumer-v0-input.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/price-consumer-v0.py.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/consumer-v0-prices.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/recheck-consumer-v0.py.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/pcs-container-source.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/consumer-v0-run.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/consumer-v0-knowledge-rerun.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/model.py.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/geometry-e16.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/before-stages.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/after-stages.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/inherited-e20-stages.json.md"]
rerun_command: ["python3", "-c", "import pathlib,sys; p=pathlib.Path(sys.argv[1]); s=p.read_text(); code=s.split('\\n```',1)[1].split('\\n',1)[1].rsplit('\\n```',1)[0]; sys.argv=[str(p),str(p.parent)]; exec(compile(code,str(p),'exec'))", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/recheck-consumer-v0.py.md"]
rerun_expect: "CONSUMER_V0_GEOMETRY_PASS semantic_bits=305 dyadic_bits=327 scenarios=6 G_log=29 opening_MODEL=523648 degraded=5"
---
# Consumer v0: G geometry and full PCS container pricing

For root, Consumer, Ledger and prover-rate: **these are DESIGN/MODEL allocations, not a producer interface, complete proof-size prediction or measured gain**. The Consumer v0 semantic contract has arrived; actual owner 2^16 BEFORE/AFTER proofs, stage/trace receipts and new factor/leaf allocation are still pending. Complete established security stays 0, target 120, and c309bb08b9af stays open.

The source contract is [Consumer DESIGN v0](../../../work/proof-size-d-tape-consumer.md), digest `sha256:b980701ef3e99b5f8dac79b65994fd5b80e7f9684641ddffff3bed5cb1ce47da`, delivered by knowledge_read#4. Lead steer `9cc582b4-32ce-484e-bbc0-eb60642e9cc2` preserves ownership: Consumer relation/factors/leaves; Ledger independent pricing; Bytes G/codec geometry; prover production changes/prove_vs/counters; root C3/NI/ABI. No production source or shared primitive changed.

The ten semantic roles total **305 bits per execution row**: three flags, four 64-bit words (a0, a1, read_result, write_bytes), write_len4, and two 21-bit output counters. Counters include the endpoint 2^20 and need carry/no-overflow constraints. Padding every role independently costs **327 bits per row**; grouping the three flags raises that to **328**; placing the whole record in one dyadic block costs **512**. These fresh-allocation examples keep the old W, so they deliberately permit duplicate semantic roles. Prover-rate must identify reuse. Neither reuse nor additional carry/match/discharge leaves is priced as an established saving.

At input32/output8, a single public table keyed by `(direction,address)` has two directions and a 32-address common domain: **64 byte rows, 40 active and 24 padded**. With eight bit columns this is **512 bits**. A concrete MODEL ordering is `[address(5),direction(1),byte_bit(3)]` LSB first. True lengths remain explicit: input addresses outside32 zero-pad after a high-offset guard; output addresses must be <L. An untyped byte table or sequential input counter would lose the Consumer contract. The verifier may compute this table's MLE directly; a public G leaf below is an optional cost axis, not a requirement.

## Conditional registry scenarios

All rows below retain the current W and other non-Tape/scan auxiliaries, remove the old Tape/scan auxiliary blocks only as a MODEL, then add the indicated fresh role components. Their execution constraints, address matches, integer carry and any other discharge leaves remain **UNKNOWN**. The headroom in consumer-v0-prices.json is available to those missing leaves; they may increase G and its schedule. No omitted cost is zero.

|Fresh role allocation hypothesis|Public table|G components|Registered bits|G log-size|Ligerito B|Full G container B|
|---|---|---:|---:|---:|---:|---:|
|ten_roles_each_dyadic|public MLE|53|430,112,768|29|523,648|537,676|
|ten_roles_each_dyadic|inside G|54|430,113,280|29|523,648|537,676|
|three_flags_grouped_rest_dyadic|public MLE|51|430,178,304|29|523,648|537,676|
|three_flags_grouped_rest_dyadic|inside G|52|430,178,816|29|523,648|537,676|
|one_padded_record|public MLE|44|442,236,928|29|523,648|537,676|
|one_padded_record|inside G|45|442,237,440|29|523,648|537,676|

The old registered volume is 455,082,048 bits. Deleting all Tape/scan auxiliaries leaves **408,682,496 bits = 6,236 bits per padded execution row**, already above the next smaller G cube's **268,435,456 bits = 4,096 per row**. Even with zero replacement volume, an additional **140,247,040 non-Tape bits** would have to disappear before halving G. The current committed virtual W segments occupy 808 columns; hypothetically deleting those as well still leaves **355,729,408 bits**, above 2^28. This arithmetic does not discharge any virtual claim or authorize deletion of a binding.

The JSON includes an exact 54-component placement example for ten fresh dyadic roles plus the public G leaf: block starts/ends, dimensions and Boolean suffixes. Old component codes are retained; new codes are **UNASSIGNED**. New role points use field-bit coordinates before cycle coordinates in this example. Its proof transcript/registry is not approved until the producer owner freezes the actual order, codes and reuse choices. The current source coordinate interface remains geometry-interface.json; in particular Tape scan wrappers are cycle-low while ordinary W/word-increment tables are column-low.

## Evaluation argument versus full G container

**523,648 B** counts only the Ligerito evaluation argument. At G log-size29, its **full current-source G PCS container is 537,676 B**, including the commitment, batching, ring switching and nested framing. This is a source-derived codec prediction, not an actual repaired-source 2^16 proof. ROM/RAM0 containers and every other stage remain separate.

|G container item|Bytes|
|---|---:|
|cm_G root|32|
|29 F256 batch-point coordinates|928|
|F256 batch value|32|
|Batch round-count u32|4|
|29 rounds x 3 F256 coefficients|2,784|
|Ring-switch length u32|4|
|256 F256 s-vector elements|8,192|
|21 ring-switch rounds x 3 F256 coefficients|2,016|
|Ring-switch final F256 value|32|
|Ligerito length u32|4|
|Ligerito evaluation argument|523,648|
|**Full G container**|**537,676**|

The packing constants differ: F128 storage packs128 bits (7 coordinates); the F256 ring-switch pair view packs256 bits (8 coordinates). Thus packed G log-length is22 while ring switching has21 rounds. The formula independently reproduces every one of the **nine saved real PCS containers** across the historical root matched pair and inherited e20 proof, using each proof's own recorded Ligerito bytes. It does not re-prove or re-verify those executions.

For the six priced allocation scenarios, literal new Tape payload, framing and total proof bytes remain **UNKNOWN**. Only the unchanged modeled G dimensions keep these two PCS counts unchanged. Field operation counts and runtime remain the prover owner's task. Root's Tape416.35 CPU seconds remains attributed to its reported profile until receipt-bound; source464ca's older profile with914816 B/16-byte D4 is distinct from the inherited F256905332 B scope.

The numeric replay passes five degraded-input controls: missing role, zero-width role, output beyond1MiB, NaN output length, and erased unknown-binding costs. It also checks public-table dimensions at output lengths0/8/65/1MiB, disjoint example intervals and all nine full PCS containers. These are numerical/contract checks, not authentication or a full security theorem. No whole prove, field-counter run, C3 change or producer implementation was launched.

Next: Consumer/prover freeze the actual component registry and factor discharge map; Ledger prices its degrees/rounds independently; Bytes consumes the frozen 2^16 proof pair and attributes literal payload/framing separately from any G/PCS schedule movement. The current before/after owner pair remains UNKNOWN.

- [consumer-v0-input.json.md](consumer-v0-input.json.md)
- [price-consumer-v0.py.md](price-consumer-v0.py.md)
- [consumer-v0-prices.json.md](consumer-v0-prices.json.md)
- [recheck-consumer-v0.py.md](recheck-consumer-v0.py.md)
- [pcs-container-source.json.md](pcs-container-source.json.md)
- [consumer-v0-run.json.md](consumer-v0-run.json.md)
- [consumer-v0-knowledge-rerun.json.md](consumer-v0-knowledge-rerun.json.md)
- [model.py.md](model.py.md)
- [geometry-e16.json.md](geometry-e16.json.md)
- [baseline/before-stages.json.md](baseline/before-stages.json.md)
- [baseline/after-stages.json.md](baseline/after-stages.json.md)
- [baseline/inherited-e20-stages.json.md](baseline/inherited-e20-stages.json.md)
