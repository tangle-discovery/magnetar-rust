---
kind: evidence
---
# Keccak recovery B

Keccak budget pass=False; counted instructions=4845 (native;5081 exact control); true-trace growth=UNKNOWN.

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

## Theta/register representation checkpoint

Keccak budget pass=False; counted instructions=4845; true-trace growth=UNKNOWN.

The best new arm saves236instructions (4.64%) against exact5081and remains749above4096. The changes preserve all24rounds, the runtime32Bseed expansion, every200Boutput and plainRV64I/Harvard/all-steps semantics. x2 and x17 now hold state lanes. Low naturally aligned writable addresses are addressed through x0; no persistent constant-base register is held. All25lanes stay in registers across rho/pi/chi. During theta only, x17 is saved/reloaded to supply the extra shift scratch. The five column parities are consumed in the dependency cycle D0,D3,D1,D4,D2, so each original parity is used twice before overwrite; C0 needs no separate spill. Rho uses the freed parity register as its shift scratch. Pi remains a generator-time lane map. Only public round constants are tabulated.

| Arm | Actual native retired | Output/control evidence |
|---|---:|---|
| Exact inherited control |5081|byte-exact rebuild; full native boundaries|
| Variable round complements |5078|full native boundaries|
| One permanent lane spill, x2 reclaimed |4984|full native boundaries|
| All25lanes in registers |4914|full native boundaries|
| Theta dependency cycle |4845|full native boundaries; official QEMU8/8; CLI controls|

[Generator](../../artifacts/verify-growth/recovery-b/keccak/gen-theta-cycle.py.md), [exact source](../../artifacts/verify-growth/recovery-b/keccak/theta-cycle/main.rs.md), [normalized ELF](../../artifacts/verify-growth/recovery-b/keccak/theta-cycle/keccak-f1600.elf.md), [source-bound build](../../artifacts/verify-growth/recovery-b/keccak/theta-cycle-build.json.md), [native receipt](../../artifacts/verify-growth/recovery-b/keccak/theta-cycle-native/receipt.json.md), [QEMU receipt](../../artifacts/verify-growth/recovery-b/keccak/theta-cycle-qemu/receipt.json.md), [CLI receipt](../../artifacts/verify-growth/recovery-b/keccak/theta-cycle-cli-controls/receipt.json.md), [FIPS34](../../artifacts/verify-growth/recovery-b/keccak/fips.json.md), [workload tests](../../artifacts/verify-growth/recovery-b/keccak/workload-tests.log.md), [selfcheck14/0/0](../../artifacts/verify-growth/recovery-b/keccak/selfcheck.log.md). Final normalized ELF sha256=01197a57b3230022c50d54fcaea3d11f8e236d0dda2a7ec85320f383b5932640. Both native engines match all8fresh/boundary seeds and80scenarios per2arm comparison; exactNhalts, N-1/4096/0do not. Full output comparator truncation/last-byte canaries reject.

The exact new arm's diagnostic8192proof accepts, VK155B and proof1060328B. Wrong output,input,program,key,proof and requested4096reject; strict4096produces neither proof nor public instance. The verifier cwd has no program; this is no OS read-denial or security claim. Official QEMU uses5new random seeds plus zero/ff/seq and confirms each full200Boutput. FIPS34and workspace workload suites/selfcheck pass; those workspace suites retain canonical root guests, while direct native/QEMU/CLI controls bind the new arm. Selfcheck's73ms->42ms is halted padding and is excluded from true-trace growth. Shared crypto, c3.rs and canonical guest paths were not changed. Root alone may integrate after independent rerun.

Rerun from repo (use unused stage names):

```sh
python3 artifacts/verify-growth/recovery-b/keccak/gen-theta-cycle.py
python3 artifacts/verify-growth/recovery-b/keccak/build-arms.py NEWBUILD control-5081 theta-cycle
python3 artifacts/verify-growth/recovery-b/keccak/measure.py NEWNATIVE control-5081 theta-cycle
python3 artifacts/reference-rv64i/provision.py
python3 artifacts/verify-growth/recovery-b/keccak/reference-check.py NEWQEMU theta-cycle
python3 artifacts/verify-growth/recovery-b/keccak/cli-check.py theta-cycle --resume
python3 scripts/reference-fips.py --out artifacts/verify-growth/recovery-b/keccak/NEWFIPS.json
env -u RUSTC_WRAPPER PATH=/opt/cache/cargo/bin:$PATH cargo build --release --offline --locked
env -u RUSTC_WRAPPER PATH=/opt/cache/cargo/bin:$PATH cargo test --release --offline --locked -p mvm --test workloads -p normalize --test interp_workloads
env -u RUSTC_WRAPPER PATH=/opt/cache/cargo/bin:$PATH bash scripts/selfcheck.sh
```

The CLI --resume reuses exact committed proof/logs and checks their argv; to generate an independent proof, copy the checker and select a fresh controls directory or move only that checkout's controls directory aside. Never relabel reused logs as a new proof. No e20native prove was run. Growth/security/virtual/tape/PCS/ISA claims remain open; manifest0and diagnosticS149/rho1/8remain frozen. Model cost UNKNOWN. Next untried route: fused theta application and rho with a changed inter-round lane orientation, scored by the same full-output/count ruler. Conventional allocation gains do not establish an ISA lower bound.
