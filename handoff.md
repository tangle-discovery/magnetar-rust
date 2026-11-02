# Magnetar Rust: stay a prototype, retake the outside check

**Recommendation: keep Magnetar a research prototype. Let the team retake the outside check and keep closing security gaps; do not adopt or build on it yet.** [Plan](review/plan.md).

Magnetar is the team's Rust build of a 2026 paper by Srinath Setty. A prover writes a proof that a program ran correctly; a verifier checks the proof against a small fingerprint of the program, never running it. The outside check is a test script the team cannot see: it proves fifteen test programs and tries to fool the verifier.

**How sure: confident about the recommendation, cautious about the next verdict.** The last release failed on one line: each test program must finish within [4,096 instructions](review/plan.md), and the prover refused longer runs. Two programs, both standard hashes, need more in the bare-bones instruction set: [4,712](review/plan.md) and [32,651](review/plan.md). The lead engineer restored the last passing release's behaviour: the prover proves the whole run however long, and the proof records the count asked for, so the verifier can check it. Both now prove and verify this way on the team's sandbox (lead engineer's word, 2026-11-02; unpublished). The check's hidden tests and independent auditor have not seen this build, so a pass is a forecast, not a result.

**Security is the open question.** The paper promises 120-bit security, meaning forging a proof is beyond realistic computation. The team has proved only parts, so it records the proven level as [0 of 120](magnetar.json.md): zero means unproven, not broken. [12 of 14 declared gaps](gaps.json.md) touch claims the check requires, each assigned to a team.

**Speed is far off.** The prover spends [2,789 microseconds of processor time per instruction proved](docs/prover-profile-e.md) on the team's sandbox; the paper's prover spends [1.67 microseconds](review/plan.md). Three teams are rebuilding the costliest stages as the paper describes: prover speed, proof size, and how verification cost grows with longer runs.

**What would change the answer:**

- The next verdict fails on something other than the instruction limit; then the team's explanation is wrong and the plan changes.
- An outside referee rejects the team's objection to the [4,096 limit](review/plan.md) for the two hash programs. Then they need smaller versions that compute the same thing, which nobody has produced.
- The check passes, the auditor accepts the whole security argument, and the speed fits your workload. Then revisit adoption.

**Next:** the coming release carries the restored behaviour and the objection; measurements go to [the lead engineer's page](docs/cycles-floor.md). 

## What changed on 2026-11-02

Each row is the lead engineer's statement of 2026-11-02. Rows marked pending will trace to [docs/cycles-floor.md](docs/cycles-floor.md) once it is recorded; until then they rest on that statement alone.

| Change | Detail | Evidence |
|---|---|---|
| Why the last check failed | The prover enforced a strict ceiling on the requested instruction count. In plain RV64I, Keccak retires [4,712 instructions](docs/keccak4712-d.md) and the SHA-256 Merkle path [32,651](review/plan.md), against a request of [4,096](review/plan.md). | [Plan](review/plan.md), [Keccak guest](docs/keccak4712-d.md) |
| What was restored | The floor rule of the lineage that passed before (the [record of 2026-10-27](RECORDS.md)): the prover proves the whole execution at the next power of two above the halt, with the requested count stamped into the proof. The verifier accepts only at that request. Both say on stderr when an execution overran the request. | [Plan](review/plan.md); pending |
| Keccak at the [4,096 request](review/plan.md) | [15 s](docs/cycles-floor.md "the lead engineer's statement of 2026-11-02; page pending") to prove on the lead engineer's [eight-core sandbox](docs/prover-profile-e.md), [1,084,924](docs/cycles-floor.md "the lead engineer's statement of 2026-11-02; page pending") proof bytes, [51 ms](docs/cycles-floor.md "the lead engineer's statement of 2026-11-02; page pending") to verify. | pending |
| SHA-256 Merkle path at the [4,096 request](review/plan.md) | [53 s](docs/cycles-floor.md "the lead engineer's statement of 2026-11-02; page pending") to prove, [1,191,724](docs/cycles-floor.md "the lead engineer's statement of 2026-11-02; page pending") proof bytes. | pending |
| Objection (referee dispute) | The team's objection to the 4,096-instruction limit carries the instruction counts of the two hash programs to an outside referee. The recorded [CHECK-DISPUTE.md](CHECK-DISPUTE.md) still holds an older objection about verifier scaling; its update is pending. | [Plan](review/plan.md); pending |
| Security parameters | Whole-system proven security stays [0 against a target of 120](magnetar.json.md). The per-level parameter bound is [123.68 bits](review/plan.md), from [149 queries at rate 1/8](magnetar.json.md). | [Manifest](magnetar.json.md), [plan](review/plan.md) |
| Teams | Prover speed, proof size and verifier growth rebuild the stages that exceed the paper's [1.67 microseconds of processor time per instruction](review/plan.md) (core-microseconds per cycle) and close the declared gaps. The whole prover costs about [1,716](docs/cycles-floor.md "the lead engineer's statement of 2026-11-02, measured by the operator on drew-gtr-pro; page pending") on the operator's machine. | [Plan](review/plan.md); pending |

## The answer so far

| Question you would ask | Answer today | Evidence |
|---|---|---|
| Does it prove the fifteen programs? | Yes, on the team's machines. Honest proofs verify; a proof with a flipped byte, a changed output, a wrong key or a changed request is rejected. The outside check last failed only on the instruction ceiling. | [Latest release page](release/rc8.md), [profile](docs/prover-profile-e.md), [soundness](docs/SOUNDNESS-CURRENT.md) |
| Is a forged proof provably out of reach? | Not yet for the whole system. The parameters alone give [123.68 bits per level](review/plan.md). The argument that joins every component has [12 open gaps](gaps.json.md) on required claims. | [Manifest](magnetar.json.md), [gaps](gaps.json.md), [soundness](docs/SOUNDNESS-CURRENT.md) |
| Does the verifier avoid rerunning the program? | Yes, by construction. It receives a [155-byte](docs/prover-profile-e.md) verifying key and never the program. Verifying a [1,048,576-row proof took 72.9 ms](docs/prover-profile-d-repaired.md) on an older build. | [Profile](docs/prover-profile-d-repaired.md), [architecture](docs/ARCHITECTURE.md) |
| How big is a proof? | [1,010,164 bytes at 65,536 rows](docs/prover-profile-e.md) on the current build. The paper reports [about 599 KiB at 4,194,304 cycles](review/plan.md). The last passing record was [777,476 bytes](RECORDS.md). | [Profile](docs/prover-profile-e.md), [records](RECORDS.md) |
| How fast? | [2,789 microseconds of processor time per row at 65,536 rows](docs/prover-profile-e.md) on the team's Intel sandbox, against the paper's [1.67](review/plan.md). The last passing record ran at [2,552 cycles per second](RECORDS.md) against the paper's [7.2 million](review/plan.md). | [Profile](docs/prover-profile-e.md), [records](RECORDS.md), [plan](review/plan.md) |
| How much memory? | [1,970,080 KiB peak at 65,536 rows](docs/prover-profile-e.md) on the current build; [6,842,108 KiB at 1,048,576 rows](docs/prover-profile-d-repaired.md) on an older build. The paper reports [about 6 GiB at 4,194,304 cycles](gaps.json.md), and the team's own finding is that the current representation cannot reach it. | [Profiles](docs/prover-profile-e.md), [gap](gaps.json.md) |
| Do independent tools agree on the outputs? | Yes on every recorded case: QEMU, Jolt's tracer and Geth agree with the delivered programs. The outside auditor's acceptance is pending. | [Gaps](gaps.json.md), [EVM reference](docs/reference-evm-j.md), [Jolt reference](docs/reference-jolt-j.md) |
| Long runs on the current build? | Unknown. The [million-row and four-million-row measurements](docs/SOUNDNESS-CURRENT.md) of the current build have not completed. | [Soundness](docs/SOUNDNESS-CURRENT.md) |

## Why this matters

Magnetar aims to let anyone check that a program ran correctly from a small proof and a small fingerprint of the program, without receiving or rerunning the program. Its security is meant to rest on SHA-256 alone, with no trusted setup, no elliptic curves and no lattices, so it would stay safe against quantum computers. The delivered code follows that design: every challenge and every commitment uses SHA-256. The missing piece is the proof that the whole system delivers the promised security. [Architecture](docs/ARCHITECTURE.md), [soundness](docs/SOUNDNESS-CURRENT.md).

## The open gaps on required claims

Twelve declared gaps touch claims the check requires. The plan assigns each as a construction repair with a measured before and after. [Gaps](gaps.json.md), [plan step 3](review/plan.md).

| Gap, in plain words | Team | Evidence |
|---|---|---|
| Intermediate values are committed instead of being checked by the arguments that produce them, as the paper requires. | Prover speed (Virtual Spartan) | [Gaps](gaps.json.md), [soundness](docs/SOUNDNESS-CURRENT.md) |
| The commitment scheme needs one evaluation argument and a final value bound before the last queries, with an independent review of how the pieces compose. | Prover speed (commitment scheme) | [Gaps](gaps.json.md), [terminal repair](docs/noninteractive-security-d.md) |
| Memory rules are not all proved: which cell was accessed, aligned loads and stores, no writes into instruction memory, and the [full address range](gaps.json.md). | Prover speed (memory); the lead engineer reviews | [Gaps](gaps.json.md), [memory construction](docs/memory-construction-e.md) |
| The instruction-table lookup must select exactly one entry; the argument is conditional on other checks. | Proof size | [Gaps](gaps.json.md) |
| The field and error ledger does not yet account for every active reduction. | Proof size | [Gaps](gaps.json.md) |
| The third register read of an output call is filled from a shadow copy; a component proof is integrated, and the gap entry is still declared. | Proof size | [Gaps](gaps.json.md), [output-call proof](docs/ecall-authentication-e.md) |
| Keccak and the SHA-256 Merkle path exceed the [4,096-instruction limit](review/plan.md). | Lead engineer, through the restored behaviour and the objection | [Gaps](gaps.json.md), [plan](review/plan.md) |
| Independent execution references exist; the outside auditor's acceptance is pending. | Verifier growth | [Gaps](gaps.json.md) |
| The theorem that turns the interactive protocol into a hash-based proof, with every loss counted, is not established. | Lead engineer with a security specialist | [Gaps](gaps.json.md), [compiler audit](docs/noninteractive-security-c.md) |

## Measurements on record

Each row names its own build and host. Compare numbers only within a row; the team credits no speedup across machines. [Release rules](review/plan.md).

| Build and host | Result |
|---|---|
| Current build, [Intel Core i7-8700 sandbox with eight CPUs and 16 GiB](docs/prover-profile-e.md) | [65,536 rows, 46,057 retired instructions; 72.79 s elapsed, 182.76 CPU s, 1,970,080 KiB peak, 1,010,164-byte proof, 155-byte key](docs/memory-construction-e.md). All controls pass. |
| Previous build, [same sandbox](docs/prover-profile-e.md) | [65,536 rows, 46,057 retired; 47.56 s elapsed, 149.47 CPU s, 1,592,336 KiB peak, 957,404-byte proof](docs/prover-profile-e.md). The memory repair since then costs time and bytes. |
| Older build, [AMD EPYC sandbox with eight CPUs and 16 GiB](docs/prover-profile-d-repaired.md) | [1,048,576 rows, 732,652 retired; 521.62 s elapsed, 2,074.36 CPU s, 6,842,108 KiB peak, 1,111,412-byte proof](docs/prover-profile-d-repaired.md). |
| Verifying that proof | [72.9 ms median, 16,864 KiB](docs/prover-profile-d-repaired.md), process start and parsing included. |
| Last passing record, [2026-10-27](RECORDS.md) | [2,552 cycles per second, 777,476-byte proof, 38.9 ms verify, 2,614,184 KiB](RECORDS.md). |
| Current build at a million rows and beyond | [Unknown](docs/SOUNDNESS-CURRENT.md). |

The current build's biggest costs are Virtual Spartan, the instruction lookup, the commitment scheme and the memory checks. Each alone exceeds the paper's whole budget, and so do [twelve stages in all](docs/prover-profile-e.md). The plan starts the rebuild with [two measured but unmerged gains](review/plan.md), one on Virtual Spartan and one on the commitment scheme, to be remeasured on one host.

## Build and rerun

Dependencies are vendored, so the build runs offline. The [library ledger](docs/library-choices.md) names each library, the alternatives rejected and the licence caveats. Native ARM measurements remain open. [Platform account](docs/handoff-before-20261031h.md).

```sh
cargo build --release --offline --locked
python3 scripts/check-release-baseline.py --out artifacts/recheck-baseline
```

## Questions still open, by page

- Lead engineer: record docs/cycles-floor.md, so the measurements of 2026-11-02 rest on a page rather than on a statement.
- Lead engineer, [CHECK-DISPUTE.md](CHECK-DISPUTE.md): the recorded page holds the older verifier-scaling objection. When the new objection is recorded, does the older one stay open beside it?
- Lead engineer, [gaps.json](gaps.json.md): the third-register gap is still declared while the [output-call proof](docs/ecall-authentication-e.md) is integrated. Is it closed, or what remains?
- Prover-speed team, [prover profile](docs/prover-profile-e.md): will the stage table be remeasured on the restored-behaviour build, and on which host?

Terms are explained in the [glossary](glossary.md).
