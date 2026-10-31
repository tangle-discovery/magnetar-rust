---
kind: plan
---
# Exact current-release profile registration

Field: zero-knowledge proof engineering. Audience: maintainers assessing stage costs on exact948144a, with security_bits=0 and required soundness gaps open. These measurements are unsafe-baseline diagnostics.

Expert moves: freeze source/build/binary/ELF/input identity before measuring; independently count nonhalt execution rows rather than trusting --cycles; reconcile external marker arrival and sampled CPU/RSS against lifetime wait4 counters, without treating samples as exact stage counters.

Raw material:948144a2d4f84455742c330318a9c770932569dc; benches/prover-profile/measure.py; native CLI and run_guest_with_end; committed fibonacci-scale.e20.elf and calibration; mounted paper docs/sources/magnetar-2026-2423.txt; Knowledge review/plan, prover-rate registration/state and inherited handoff. Canonical stage-profile.md is unavailable in visible Knowledge at registration; repaired9882 completion remains unavailable.

Methods: cargo build --release --offline --locked with Rust1.90.0 and unchanged release opt-level3/thinLTO/codegen-units4/panic abort; native selfcheck/current-binding controls; /proc20ms sampling and os.wait4; exact trace and tape component geometry; paper Tables2/3 time/operation conversion. No tuning or protocol edits.

Outside check: offline locked build exits0; GUEST_ELF=$PWD/guests/fibonacci.elf bash scripts/selfcheck.sh reports FAIL=0; scripts/check-current-binding.py reports NATIVE_CURRENT_BINDING_PASS; exact e20 profile exits0, output agrees with146525-step wrapping Fibonacci, and separate native verifier exits0. Reject a profile claim if trace bucket is not2^20, if the execution has at most2^19 real rows, if provenance differs, or proof verification fails. Stage CPU/RSS remain sampled with uncertainty even on success. The parent independently integrates/rechecks; no outside security acceptance is implied.

Hypothesis: unchanged current release retains VS/tape cost concentration. Rival: inherited source/workload or attribution differences explain it. Decisive artifact: current-stage-profile.md with source-bound stage tables, raw observations, trace certificate and a native proof verification receipt.

```text
Own the exact current-release2^20 diagnostic at948144a. Start from native code, committed scale ELF/seed and paper Tables2/3; bind toolchain, source/tree, binaries, ELF/input, commands, host and quotas. Use unmodified measure.py and independently count the real execution before attributing wall/CPU/RSS/work/parallelism. Retain inherited625.462636s/i9-9900K/912812B and9882 unavailable status separately. End with offline/selfcheck/current-binding controls, native proof acceptance and exact representation counts, keeping security_bits0 and historical rc3 opt3/1.92x doubling/about1000x caveats explicit.
```

Outcomes: verified diagnostic; partial; unavailable inherited evidence; failed native run. A blocked profile preserves all logs and advances the independent tape representation count. Forty-five-minute check-in publishes actual artifacts and configured disco ref. All deliverables are Knowledge pages under work/prover-rate/profile/; root owns integration/releases.
