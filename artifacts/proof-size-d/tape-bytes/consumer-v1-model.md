---
kind: evidence
outcome: checked-source-anatomy-and-DESIGN-v1-geometry
evidence_artifacts: ["pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/consumer-v1-source/binding.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/consumer-v1-source/contract.md.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/consumer-v1-source/current-kinds.rs.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/consumer-v1-source/current-leaves.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/consumer-v1-source/design-schedules.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/consumer-v1-source/geometry-receipt.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/consumer-v1-source/receipt.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/consumer-v1-source/settlement.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/consumer-v1-source/source-anchors.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/price-consumer-v1.py.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/recheck-consumer-v1.py.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/consumer-v1-prices.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/consumer-v1-run.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/consumer-v1-state.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/publication-recovery-v1.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/failed-batch-3.txt.gz.b64.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/failed-batch-4.txt.gz.b64.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/consumer-v1-knowledge-rerun.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/model.py.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/freeze.json.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/inherited-tape.bin.gz.b64.md", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/baseline/inherited-tape-binding.json.md"]
rerun_command: ["python3", "-c", "import pathlib,sys; p=pathlib.Path(sys.argv[1]); s=p.read_text(); code=s.split('\\n```',1)[1].split('\\n',1)[1].rsplit('\\n```',1)[0]; sys.argv=[str(p),str(p.parent)]; exec(compile(code,str(p),'exec'))", "pages/magnetar-rust-sandbox/artifacts/proof-size-d/tape-bytes/recheck-consumer-v1.py.md"]
rerun_expect: "CONSUMER_V1_BYTES_PASS Base=56 Public=114 direct=5 Tape_e16_MODEL=35564 named_G_scenarios=4 G_log=29 affine_A_maps=8 degraded=4"
---
# Consumer v1: exact old terminals and proposed G leaf geometry

Use the checked Consumer v1 factor/leaf contract below for producer review. **The new Tape codec, full proof size and actual owner 2^16 BEFORE/AFTER pair remain UNKNOWN.** This packet contains exact frozen old-byte anatomy plus DESIGN/MODEL allocations and codec hypotheses. No size, runtime or security gain is claimed. Full-system established security stays 0, target 120; required gaps and c309bb08b9af remain open.

Consumer source is immutable `f75bddf18339884609b53a88a31cf062841f3c46` at the supplied restricted ref. Its contract bytes hash to `a96e7c488a78d3435549331c1c1e968a0913fa022b0d78f9000be8cedc281fcc`. I read the full source through Git while the Knowledge read remains pending. The source snapshots, original native receipt and all 20 degree fixtures are preserved unchanged. Consumer's 16 honest / 240 malformed / four invalid-program results are attributed to that receipt; this worker did not duplicate them.

**Critical interface:** input reads are random access, output writes are sequential. ECIN is constrained off read rows in the current CPU relation, so masking requires an explicit CPU bind. Each affine match final must be rebuilt from its A evaluation and that A evaluation must reach common G. A Derived label does not authenticate it. A virtual Tape consumer must consume the complete 69-bit/128-column claim at the exact producer point; old D4 alone is insufficient. These remain required implementation checks, not conclusions established by this geometry replay.

## Exact current terminal anatomy

Consumer's literal source inventory matches the frozen F256 Tape bytes: 56 Base occurrences and 114 Public finals across nine sumchecks, plus five returned direct claims. Those direct claims use only one separately encoded D4 scalar; D1/D2/D3 are public-derived and D4's two claims reuse the same value. A returned claim is therefore not automatically another serialized field element.

|Old sumcheck|Base finals|Public finals|Base B|Public B|
|---|---:|---:|---:|---:|
|S1v|4|8|128|256|
|S1c|10|12|320|384|
|S1t|3|6|96|192|
|S2n|4|5|128|160|
|S3n|10|8|320|256|
|S4b|5|31|160|992|
|S4c|8|14|256|448|
|S6|6|16|192|512|
|S7|6|14|192|448|
|**Total**|**56**|**114**|**1,792**|**3,648**|

Every terminal is mapped to its exact 32-byte interval in the inherited 40,316-byte Tape section of the source-bound 905,332-byte e20 proof. Base rows also carry the G component index, dimension and exact factor-position permutation. The map is calibrated on actual frozen bytes; it is not a new e20 prove or repaired-source size result. At the source-model e16 point, all 35,564 bytes sum as coefficients29,056 + Base finals1,792 + Public finals3,648 + D4 32 + framing/metadata1,036. No public-final omission or codec saving is claimed.

## Separate public tables and named G families — DESIGN

The v1 interface uses separate public input/output bit tables `P(q,b)`: input address width5 gives256 bits; eight output bytes have address width3 and64 bits. Both are verifier-computable public MLEs and require zero G allocation in this DESIGN. Their total logical public table is40 byte rows/320 bits here; the earlier v0 combined-table64-row scenario remains a historical alternative, not this contract.

At n16, an input address component has local coordinates `[cycle16,lane3,selector3]`, 64T bits with five meaningful address slices. Output uses `[cycle16,lane3,selector2]`, 32T bits with three meaningful slices. Masks use `[cycle16,lane3]` (8T each). Each 21-bit counter uses `[cycle16,selector5]` (32T, including11 padding slices); a 22-bit carry family also occupies32T. Padding is zero and needs an authenticated local constraint/layout rule.

All scenarios below retain the current W (including direct Tape) and other non-Tape/scan auxiliaries. They hypothetically replace old Tape/scan auxiliaries with the named v1 families. Existing CPU aliases, high-offset/decode/product intermediates, complete local residuals and any additional carry/pinning families remain UNKNOWN. They may consume the stated G padding or increase its dimension.

|Named allocation hypothesis|New bits per cycle|G components|Registered bits|G log-size|
|---|---:|---:|---:|---:|
|affine_core_only|208|50|422,313,984|29|
|affine_core_and_lane_sums_carries|848|54|464,257,024|29|
|affine_core_lanes_and_both_byte_copies|976|56|472,645,632|29|
|committed_matches_core_only|240|56|424,411,136|29|

The 208T core is two masks, padded input/output address components, before/after counters and one carry family. Adding unrolled per-lane input sum/carry and output sum/carry families adds640T; materializing both byte tables adds128T. The committed-match alternative retains16aT match tables and still needs explicit pinning; the affine-address alternative needs exact affine final closing. Numeric component codes remain UNASSIGNED. These are incomplete allocation hypotheses, not an implemented producer or a binding-deletion authorization.

All four priced G dimensions retain the source-model 523,648-byte Ligerito argument. Under the unchanged current G container codec at log-size29, the full G PCS container is537,676 bytes, including commitment, batch, ring switching and framing; ROM/RAM0 and other stages remain separate. This repeats the prior container formula's nine real-opening calibrations and does not assert a new full proof size.

## Exact proposed A-point forwarding

Consumer's lookup sumcheck order is `[byte_bit3,public_address_a,lane3,cycle_n]`. The mask closes at cycle coordinates followed by lane coordinates; the public table closes at address coordinates followed by byte-bit coordinates. Match k closes from `1 + rho_q[k] + A_k(rho_cycle,rho_lane)`. The eight input/output A aliases in the JSON identify those kernel positions, then append the fixed Boolean selector for k to obtain the packed address component's own `[cycle,lane,selector]` point. Its deterministic G suffix comes after those local coordinates once the producer freezes the registry. No guessed prefix point or Derived-only final is accepted by the interface.

Counter successor produces21 before and21 after leaves. If every closing value is explicitly sent, that is1,344 F256 bytes; the actual counter codec/factorization is UNKNOWN. The42 boundary values can be verifier-derived from zero and public L at exact Boolean row/bit points, adding no new value payload in that construction while still requiring PCS binding. Counter carries, range and length checks remain in the local block.

The virtual Tape128-column claim must split into its lower64 byte columns and upper length4/valid1 slots, with all59 padding columns zero. Its Y_out, length and valid evaluations must use the exact incoming column/cycle point. This point-level consumer obligation is preserved even when a byte-only D4 check passes.

## Conditional lookup wire prices; full Tape remains UNKNOWN

If the producer adopts the current ScProof encoding, the input lookup has27 rounds/degree sum149 and output has25 rounds/degree sum107. These are conditional sumcheck fixtures, not a composed interactive or NI bound; Ledger owns composition.

|Direction|Final encoding hypothesis|F256 final values|Framing B|Coefficient B|Final B|Subtotal B|
|---|---|---:|---:|---:|---:|---:|
|input|A replaces match slot|10|120|5632|320|6072|
|input|retain match and A|15|120|5632|480|6232|
|output|A replaces match slot|8|112|4224|256|4592|
|output|retain match and A|11|112|4224|352|4688|

Replacing a match slot with its A value requires explicit verifier reconstruction and forwarding. Retaining both match and A adds the shown scalar payload but does not by itself authenticate A. These subtotals exclude CPU/local checks, counters, carries, complete virtual-Tape consumption and new caller framing. They cannot be subtracted from the old full Tape size to claim an improvement.

The standalone numerical replay verifies all immutable Consumer source hashes, all20 fixture schedules, the170 exact old terminal intervals, four named G scenarios and eight affine A forwarding maps. It rejects four incomplete artifacts. This tests source/data accounting, not cryptographic authentication or the new proof relation. No whole prove, field-counter run, C3/NI/compiler change or full ABI certification was performed.

Knowledge source batches5/6 failed after900-second lock waits; read9 failed behind a mutation epoch. Exact errors and compressed original proposals are retained. Coordinator retries are pending as13/14; the original calls are resolved failures and were not duplicated. The Consumer contract read is pending as12; the immutable supplied Git ref provided the source for continued work. A coordinator `blocked=false` response with a pending inner receipt is not a successful completed Knowledge write.

Next eligible route is the actual producer's frozen2^16 before/after source/ELF/compiler/seed/hardware/proof/trace/stage and native honest/rejection receipts, plus its complete allocation/factor/discharge list. Consumer and Ledger must keep the same interface. Root's Tape416.35 CPU seconds remains attributed until source/receipt-bound; no new speed comparison is made. Preserve prior7037f887 byte/native scopes and the exact unchanged field/hash/transcript/PCS interfaces.

- [consumer-v1-source/binding.json.md](consumer-v1-source/binding.json.md)
- [consumer-v1-source/contract.md.md](consumer-v1-source/contract.md.md)
- [consumer-v1-source/current-kinds.rs.md](consumer-v1-source/current-kinds.rs.md)
- [consumer-v1-source/current-leaves.json.md](consumer-v1-source/current-leaves.json.md)
- [consumer-v1-source/design-schedules.json.md](consumer-v1-source/design-schedules.json.md)
- [consumer-v1-source/geometry-receipt.json.md](consumer-v1-source/geometry-receipt.json.md)
- [consumer-v1-source/receipt.json.md](consumer-v1-source/receipt.json.md)
- [consumer-v1-source/settlement.json.md](consumer-v1-source/settlement.json.md)
- [consumer-v1-source/source-anchors.json.md](consumer-v1-source/source-anchors.json.md)
- [price-consumer-v1.py.md](price-consumer-v1.py.md)
- [recheck-consumer-v1.py.md](recheck-consumer-v1.py.md)
- [consumer-v1-prices.json.md](consumer-v1-prices.json.md)
- [consumer-v1-run.json.md](consumer-v1-run.json.md)
- [consumer-v1-state.json.md](consumer-v1-state.json.md)
- [publication-recovery-v1.json.md](publication-recovery-v1.json.md)
- [failed-batch-3.txt.gz.b64.md](failed-batch-3.txt.gz.b64.md)
- [failed-batch-4.txt.gz.b64.md](failed-batch-4.txt.gz.b64.md)
- [consumer-v1-knowledge-rerun.json.md](consumer-v1-knowledge-rerun.json.md)
- [model.py.md](model.py.md)
- [freeze.json.md](freeze.json.md)
- [baseline/inherited-tape.bin.gz.b64.md](baseline/inherited-tape.bin.gz.b64.md)
- [baseline/inherited-tape-binding.json.md](baseline/inherited-tape-binding.json.md)
