---
kind: evidence
---
# Keccak recovery B

Keccak budget pass=False; counted instructions=5078 (new native result;5081 exact control); true-trace growth=UNKNOWN.

Fresh source recovery starts at exact root 78ae09dd3286bb623dd6389ac119350f58335773 in sandbox-765848a73a83. Native session and first real command, mount hashes, actual capabilities and unknown model cost are retained in ../../artifacts/verify-growth/recovery-b/keccak/admission.json. No native session resumption is claimed. Inputs commission, recovery-a lead and Keccak route reports were read before source changes. Exact fc40b042 candidate and 1302ef9 checkpoint are available through fetched authorized refs.

Field: RV64I cryptographic implementation. Expert moves: bind generated source to normalized ELF; test exact N/N-1/4096 and full 200B outputs on fresh/boundary seeds; keep third-party QEMU and FIPS evidence distinct. Raw material: exact prior generator, source, native receipts and independent model. Methods: affine mask propagation through theta/rho/pi, per-round Chi Boolean cost search, native mvm/normalize and official rv64i QEMU. Outside pass: full24 rounds and full200B runtime output, plainRV64I and <=4096 actual retired instructions, honest diagnostic proof accepts and all required rejects pass. A lower implementation cost alone proves no impossibility or optimality.

```text
Derive a new per-round complemented or theta/rotation fused Keccak representation from the exact5081source, implement it immediately, measure it against a faithfully rebuilt5081control with native full-output/budget boundaries, then gate any integration proposal on locked offline release, native correctness/rejections, QEMU, FIPS and selfcheck. Keep shared crypto and the fixed acceptance checks unchanged.
```

Hypothesis: variable complements lower Chi instruction cost enough to improve5081; rival: complement transitions erase the gain. Decisive artifact: per-round simulated generator plus source-matched native count and independent full outputs. Theta/rotation fusion is the next route after that result. No prover microtuning. Root owns integration. Work remains active; operator controls deadline;40min is a checkpoint.

## First measured checkpoint

The per-round complement arm retires5078instructions on each of8seeds, versus5081for the byte-exact rebuilt control. Native mvm and normalize agree in80scenarios each (2arms x8seeds x full/N/N-1/4096/0). Both arms match all200outputbytes from the independent mandatory model, halt atN and reject halt atN-1/4096/0. Generator simulation agrees at every round. Three saved instructions do not close the982instruction gap. No integration is proposed yet: official QEMU, fresh proof/rejections, FIPS and selfcheck for this exact new arm remain UNKNOWN; locked offline release passed21.50s. True-trace growth remains UNKNOWN.

[Native receipt](../../artifacts/verify-growth/recovery-b/keccak/first-native/receipt.json.md), [native output](../../artifacts/verify-growth/recovery-b/keccak/first-native.log.md), [generator](../../artifacts/verify-growth/recovery-b/keccak/gen-variable-complement.py.md), [mask schedule](../../artifacts/verify-growth/recovery-b/keccak/mask-schedule.json.md), [exact source](../../artifacts/verify-growth/recovery-b/keccak/variable-complement/main.rs.md), [normalized ELF](../../artifacts/verify-growth/recovery-b/keccak/variable-complement/keccak-f1600.elf.md), [build receipt](../../artifacts/verify-growth/recovery-b/keccak/build-receipt.json.md), [locked release](../../artifacts/verify-growth/recovery-b/keccak/build-release.log.md).

Run from repo: `python3 artifacts/verify-growth/recovery-b/keccak/measure.py UNUSEDSTAGE control-5081 variable-complement`. Expected `NATIVE_KECCAK_BOUNDARIES_PASS 80 scenarios {"control-5081": [5081], "variable-complement": [5078]} Keccak_budget_pass=False`. The sampler used20starts x1500000single-bit moves, deterministic simulated annealing. This heuristic coverage proves no lower bound. The C compiler warned that the17hex-digit seed literal truncated to64bits; actual source and compiler output are preserved, and the fixed resulting schedule is independently simulated/native-tested. The control and best schedule are committed, so no search rerun is needed to reproduce the measured implementation.

Approach ledger: per-round complement schedule MEASURED5078 (3saved); theta/rotation/register representation fusion UNTRIED, claimed by this worker. Next decisive test frees a persistent constant-base register to reduce lane spill traffic, then compares its true count with its extra RC addressing cost. All required security/virtual/tape/PCS/ISA claims remain open; diagnosticS149/rho1/8 and manifest0 frozen. Model cost UNKNOWN. This is a checked partial result, not the4096pass or a proposal for root integration.
