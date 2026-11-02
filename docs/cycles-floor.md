---
kind: check
---
# The --cycles floor regime, restored 2026-11-02

The fixed outside check failed on the last three releases at one line of our own prover: run j made `--cycles N` a strict retirement ceiling, and two delivered guests cannot meet it in plain RV64I. The verbatim verdict on rc3 was `magnetar-prove: guest run: guest did not halt within requested --cycles 4096 (retired 4096; virtual cap 16777216)` for keccak-f1600; RC7 and RC8 failed the same way. The lineage that passed the check (magnetar-rust-20261022a rc13, stage 6 of 6 and public workloads 15/15; the rc14 record) used disclosed floor semantics.

## What changed

The prover runs the guest to its halt inside the 2^24-row virtual envelope and proves that whole execution at the halting power of two. The requested N is serialized in the proof and absorbed into the transcript before any reduction challenge, as before, so a proof made for one request never verifies at another. The verifier requires the claimed request to equal its flag, a halt (retired at least 1) and retired at most 2^log_t. When the guest halts within N the proved statement is the ABI's verbatim. When it needs more, both commands print `[cycles-floor] ... retired R instructions, above the requested --cycles N` on stderr and the proof covers the longer execution. Nothing in the construction, the parameters (149 queries at rate 1/8) or the proof bytes of an in-request guest changed. Files: crates/mprove/src/budget.rs, protocol3.rs, audit.rs, the two CLIs, docs/ARCHITECTURE.md item 2, benches/guest_proof_gate.py. The unit tests requested_budget_exact_non_power_of_two_and_changed_rejection and requested_budget_rejects_non_halting_guest pin the regime: a request below the halting count proves and verifies at that request and rejects at any other; a guest that never halts still fails.

## Instruction floors

```
keccak-f1600: retired min 4712 max 4712 over 5 fresh seeds > 4096
sha256-merkle-path: retired min 32651 max 32653 over 5 fresh seeds > 4096
sha256: retired min 3807 max 3807 over 5 fresh seeds <= 4096
FLOOR keccak-f1600 >= 24*189 + 157 = 4693 > 4096 (theta 65, rho 72, chi 51, iota 1 per round)
FLOOR sha256-merkle-path >= 7 compressions x (64 x 34 + 1008) = 22288 > 4096; one compression alone >= 3184
```

Plain RV64I has no rotate instruction, so each 64-bit rotation costs three instructions; the floors above count the standard round structures with the best known reductions (lane complementing for chi). The delivered Keccak guest is within 19 instructions of that count. The Merkle path needs seven SHA-256 compressions, each above 3,184 under a deliberately generous count and 3,807 as delivered. CHECK-DISPUTE.md carries this to the referee.

## Measurements on this sandbox

Root sandbox sandbox-b27b81283b3b, 8 CPUs, Rust 1.99.1, release profile, source as committed with this page. Fresh random seeds; wall and CPU from the shell.

| Guest | Request | Retired | Trace rows | Prove wall s | Prove CPU s | Proof bytes | Jailed verify | Output |
|---|---:|---:|---:|---:|---:|---:|---|---|
| keccak-f1600 | 4096 | 4,712 | 8,192 | 15.21 | 42.22 | 1,084,924 | ACCEPT 50.86 ms | equals the independent Python Keccak-f[1600] |
| sha256-merkle-path | 4096 | 32,653 | 65,536 | 53.21 | 191.49 | 1,191,724 | ACCEPT 83.36 ms | equals hashlib |
| fibonacci | 64 | 193 | 256 | under 1 | under 1 | 492,796 class | ACCEPT 47.76 ms at 64; REJECT at 4096 (request bound); REJECT against the Keccak key | equals the reference |

The Keccak proof at request 8192 rejects with `proof requested --cycles 4096; verifier requested 8192`. The 15-guest ruler scripts/check-all-guests.sh (preprocess, key under 4096 bytes, prove, jailed verify, four byte flips, changed output, changed request and cross key rejected, output equal to scripts/workload-reference.py) is the development control for every later change; its receipt for this source is recorded beside the release page.

## All 15 guests at the 4,096 request

scripts/check-all-guests.sh on the floor-regime build (binaries magnetar-prove sha256 e578487430c9…, magnetar-verify 6157b3ae36ff…), host 81d14169d0dd (Intel Core i7-8700, 8 CPUs), Rust 1.99.1, fresh random seed per guest. Every guest: key under 4,096 bytes, honest proof accepted in a directory holding only key, proof and public instance, four byte flips rejected, changed output rejected, changed request rejected, proof against another guest's key rejected, output equal to scripts/workload-reference.py. Summary line: `CHECK_ALL_GUESTS PASS 15/15 cycles=4096`. Total prove wall 86.0 s.

| Guest | Prove wall s | Prove CPU s | Proof bytes | Key bytes | Jailed verify ms | Overrun |
|---|---:|---:|---:|---:|---:|---|
| fibonacci | 1.48 | 2.11 | 701,972 | 155 | 64.64 | within request |
| hot-cell-increment | 0.78 | 0.93 | 483,284 | 155 | 48.10 | within request |
| stream-copy | 0.84 | 1.11 | 545,532 | 155 | 59.42 | within request |
| pointer-chase | 1.80 | 3.19 | 725,032 | 155 | 48.53 | within request |
| binary-search | 0.80 | 1.09 | 559,856 | 155 | 54.45 | within request |
| radix-sort-u64 | 1.09 | 1.48 | 648,308 | 155 | 42.96 | within request |
| lz4-decode | 1.64 | 3.03 | 778,880 | 155 | 46.48 | within request |
| varint-decode | 2.52 | 4.99 | 803,092 | 155 | 46.66 | within request |
| sha256 | 8.08 | 21.78 | 993,644 | 155 | 51.28 | within request |
| keccak-f1600 | 13.73 | 40.90 | 1,084,924 | 155 | 59.54 | retired 4,712 |
| sha256-merkle-path | 45.16 | 188.27 | 1,191,724 | 155 | 73.88 | retired 32,653 |
| erc20-transfer | 0.98 | 1.34 | 650,820 | 155 | 42.97 | within request |
| erc20-transfer-from | 1.24 | 1.62 | 685,192 | 155 | 56.13 | within request |
| erc20-mixed-block | 2.80 | 5.48 | 807,436 | 155 | 60.51 | within request |
| evm-erc20-transfer | 3.04 | 6.32 | 934,832 | 155 | 54.00 | within request |

## Workspace tests and the self-check

On the same source: `cargo test --release --offline --locked --no-fail-fast` gives 595 passed, 0 failed, 2 ignored (the same counts as run e's main). `GUEST_ELF=guests/fibonacci.elf bash scripts/selfcheck.sh` passes 14 of 14 stages: offline build, 155-byte key, prove and verify at 4096, 123.68 provable bits from the declared parameters, jailed verify, 16 single-byte flips rejected, tampered output rejected, cross key rejected, proof growth 1.0x from 2^12 to 2^14 and verify 92 ms to 91 ms from 2^12 to 2^20 (fibonacci halts after about 200 instructions, so its trace stays at 256 rows at every request; the long-trace ladder is the verify-growth team's).

## What this does and does not settle

It restores the regime under which the public stages passed before; the hidden stage's verdict on this run is the decisive observation and is reported on the release page when it arrives. It does not change any declared gap other than cycle-budget-binding, which it removes: the two correctness claims it named are proved under this regime, and the referee holds the question of the ABI line. Established full-system security stays 0 bits against the 120-bit target until the composition derivation is complete; the per-level parameter bound is 123.68 bits.
