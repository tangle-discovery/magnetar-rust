# Magnetar Rust: stay a prototype, retake the check

**Recommendation: keep Magnetar a research prototype. Let the team retake the outside check and keep closing security gaps; do not adopt or build on it yet.** [Plan](review/plan.md).

Magnetar is the team's Rust build of a 2026 paper by Srinath Setty. A prover writes a proof that a program ran correctly; a verifier checks the proof against a small fingerprint of the program, never running it. The outside check is a test script the team cannot see: it proves fifteen test programs and tries to fool the verifier.

**How sure: confident about the recommendation, cautious about the next verdict.** The last release failed on one line: each test program must finish within [4,096 instructions](docs/cycles-floor.md), and the prover refused longer runs. Two hash programs need [4,712](docs/cycles-floor.md) and [32,651](docs/cycles-floor.md) instructions. The fix restores the last passing release's behaviour: the prover proves the whole run however long, and the proof also records that [4,096](docs/cycles-floor.md) was asked for, so the verifier knows the request, and the prover and verifier both report the overrun. All [15 of 15](docs/cycles-floor.md) test programs now pass the team's own copy of the check's public steps; the release awaits its verdict, and a pass is a forecast, not a result: the check's hidden tests have not seen this build.

**Security is the open question.** The paper promises 120-bit security: forging a proof is beyond realistic computation. The team has proved only parts and records the proven level as [0 of 120](magnetar.json.md): zero means unproven, not broken. It lists [13 known gaps](gaps.json.md); [11](gaps.json.md) block claims the check requires, each with an owner.

**Speed is far off.** The prover spends [2,789 microseconds of processor time per instruction proved](docs/prover-profile-e.md); the paper's prover spends [1.67 microseconds](review/plan.md). Three teams (prover speed, proof size, verification time on long runs) rebuild the prover's costliest stages as the paper describes.

**What would change the answer:**

- The next verdict fails on something other than the instruction limit; then the team's explanation is wrong and the plan changes.
- The team has formally objected to the [4,096 limit](CHECK-DISPUTE.md) for the two hash programs, arguing no honest version of them fits; the check's referee rules on it. If rejected, they need smaller versions nobody has.
- The check passes, its independent auditor accepts the whole security argument, and the speed fits your workload. Then revisit adoption.

**Next:** the release carries the fix and the objection; measurements are on [the lead engineer's page](docs/cycles-floor.md). 

## What changed on 2026-11-02

| Change | Detail | Evidence |
|---|---|---|
| Why the last three releases failed the check | The prover enforced a strict ceiling on the requested instruction count. In the plain RISC-V instruction set, which has no rotate instruction, Keccak retires [4,712 instructions](docs/cycles-floor.md) and the SHA-256 Merkle path [32,651 to 32,653](docs/cycles-floor.md), against a request of [4,096](docs/cycles-floor.md). | [Floor regime](docs/cycles-floor.md), [Keccak guest](docs/keccak4712-d.md) |
| What was restored | The floor rule of the lineage that passed before (the [record of 2026-10-27](RECORDS.md)): the prover proves the whole execution at the next power of two above the halt, with the requested count written into the proof before any challenge is drawn. The verifier accepts only at that request, and both commands say on the error stream when an execution overran it. Nothing in the construction, the parameters or the proof bytes of an in-request program changed. | [Floor regime](docs/cycles-floor.md), [architecture](docs/ARCHITECTURE.md) |
| Keccak at the [4,096 request](docs/cycles-floor.md) | [15.21 s to prove on the lead engineer's eight-CPU sandbox, 1,084,924 proof bytes, accepted in 50.86 ms](docs/cycles-floor.md) by a verifier that cannot see the program. [A proof at the 8,192 request is rejected at 4,096](docs/cycles-floor.md). | [Floor regime](docs/cycles-floor.md) |
| SHA-256 Merkle path at the [4,096 request](docs/cycles-floor.md) | [53.21 s to prove, 1,191,724 proof bytes, accepted in 83.36 ms](docs/cycles-floor.md). | [Floor regime](docs/cycles-floor.md) |
| All fifteen programs | The team's own copy of the check's public steps passes [15 of 15](docs/cycles-floor.md): key under the cap, honest proof accepted with the program absent, four byte flips, a changed output, a changed request and another program's key all rejected, outputs equal to the independent reference. [Proofs run 483,284 to 1,191,724 bytes, verification 43 to 74 ms, 86 s total proving](release/rc9.md). | [Floor regime](docs/cycles-floor.md), [release](release/rc9.md) |
| Objection to the check | The team's objection, filed as [CHECK-DISPUTE.md](CHECK-DISPUTE.md), asks the referee to rule that the restored behaviour meets the check's halting line for the two hash programs, or to name the request at which they must be proved. The earlier objection about verifier scaling stays open beside it. | [Objection](CHECK-DISPUTE.md), [release](release/rc9.md) |
| Gaps | The gap about the instruction ceiling is removed, because the two programs now prove under the restored behaviour and the referee holds the question. [13 gaps](gaps.json.md) remain declared. | [Gaps](gaps.json.md), [release](release/rc9.md) |
| Security parameters | Whole-system proven security stays [0 against a target of 120](magnetar.json.md). The per-level parameter bound is [123.68 bits](review/plan.md), from [149 queries at rate 1/8](magnetar.json.md). | [Manifest](magnetar.json.md), [plan](review/plan.md) |
| Teams | Prover speed, proof size and verifier growth rebuild the stages that exceed the paper's [1.67 microseconds of processor time per instruction](review/plan.md) (core-microseconds per cycle) and close the declared gaps. This release changes no stage cost, [by construction](release/rc9.md). The lead engineer also reports the operator's reading on drew-gtr-pro, about 1,716, as a statement of 2026-11-02 that no page carries yet. | [Plan](review/plan.md), [release](release/rc9.md) |

## The answer so far

| Question you would ask | Answer today | Evidence |
|---|---|---|
| Does it prove the fifteen programs? | Yes, on the team's machines: [15 of 15](docs/cycles-floor.md) pass the team's copy of the check's public steps. Honest proofs verify; a proof with a flipped byte, a changed output, a wrong key or a changed request is rejected. The outside verdict on this release is pending. | [Floor regime](docs/cycles-floor.md), [release](release/rc9.md) |
| Is a forged proof provably out of reach? | Not yet for the whole system. The parameters alone give [123.68 bits per level](review/plan.md). The argument that joins every component has [11 open gaps](gaps.json.md) on required claims. | [Manifest](magnetar.json.md), [gaps](gaps.json.md), [soundness](docs/SOUNDNESS-CURRENT.md) |
| Does the verifier avoid rerunning the program? | Yes, by construction. It receives a [155-byte](docs/cycles-floor.md) verifying key and never the program. Verifying a [1,048,576-row proof took 72.9 ms](docs/prover-profile-d-repaired.md) on an older build; the fifteen proofs of this release verify in [43 to 74 ms](release/rc9.md). | [Release](release/rc9.md), [profile](docs/prover-profile-d-repaired.md), [architecture](docs/ARCHITECTURE.md) |
| How big is a proof? | [483,284 to 1,191,724 bytes](release/rc9.md) across the fifteen programs at the 4,096 request; [1,010,164 bytes at 65,536 rows](docs/prover-profile-e.md) on the current build. The paper reports [about 599 KiB at 4,194,304 cycles](review/plan.md). The last passing record was [777,476 bytes](RECORDS.md). | [Release](release/rc9.md), [profile](docs/prover-profile-e.md), [records](RECORDS.md) |
| How fast? | [2,789 microseconds of processor time per row at 65,536 rows](docs/prover-profile-e.md) on the team's Intel sandbox, against the paper's [1.67](review/plan.md). The last passing record ran at [2,552 cycles per second](RECORDS.md) against the paper's [7.2 million](review/plan.md). | [Profile](docs/prover-profile-e.md), [records](RECORDS.md), [plan](review/plan.md) |
| How much memory? | [1,970,080 KiB peak at 65,536 rows](docs/prover-profile-e.md) on the current build; [6,842,108 KiB at 1,048,576 rows](docs/prover-profile-d-repaired.md) on an older build. The paper reports [about 6 GiB at 4,194,304 cycles](gaps.json.md), and the team's own finding is that the current representation cannot reach it. | [Profiles](docs/prover-profile-e.md), [gap](gaps.json.md) |
| Do independent tools agree on the outputs? | Yes on every recorded case: QEMU, Jolt's tracer and Geth agree with the delivered programs, and this release's outputs equal the independent Python reference. The outside auditor's acceptance is pending. | [Gaps](gaps.json.md), [EVM reference](docs/reference-evm-j.md), [Jolt reference](docs/reference-jolt-j.md), [floor regime](docs/cycles-floor.md) |
| Long runs on the current build? | Unknown. The [million-row and four-million-row measurements](docs/SOUNDNESS-CURRENT.md) of the current build have not completed. | [Soundness](docs/SOUNDNESS-CURRENT.md) |

## Why this matters

Magnetar aims to let anyone check that a program ran correctly from a small proof and a small fingerprint of the program, without receiving or rerunning the program. Its security is meant to rest on SHA-256 alone, with no trusted setup, no elliptic curves and no lattices, so it would stay safe against quantum computers. The delivered code follows that design: every challenge and every commitment uses SHA-256. The missing piece is the proof that the whole system delivers the promised security. [Architecture](docs/ARCHITECTURE.md), [soundness](docs/SOUNDNESS-CURRENT.md).

## The open gaps on required claims

Eleven of the thirteen declared gaps touch claims the check requires. The plan assigns each as a construction repair with a measured before and after. [Gaps](gaps.json.md), [plan step 3](review/plan.md).

| Gap, in plain words | Team | Evidence |
|---|---|---|
| Intermediate values are committed instead of being checked by the arguments that produce them, as the paper requires. | Prover speed (Virtual Spartan) | [Gaps](gaps.json.md), [soundness](docs/SOUNDNESS-CURRENT.md) |
| The commitment scheme needs one evaluation argument and a final value bound before the last queries, with an independent review of how the pieces compose. | Prover speed (commitment scheme) | [Gaps](gaps.json.md), [terminal repair](docs/noninteractive-security-d.md) |
| Memory rules are not all proved: which cell was accessed, aligned loads and stores, no writes into instruction memory, and the [full address range](gaps.json.md). | Prover speed (memory); the lead engineer reviews | [Gaps](gaps.json.md), [memory construction](docs/memory-construction-e.md) |
| The instruction-table lookup must select exactly one entry; the argument is conditional on other checks. | Proof size | [Gaps](gaps.json.md) |
| The field and error ledger does not yet account for every active reduction. | Proof size | [Gaps](gaps.json.md) |
| The third register read of an output call is filled from a shadow copy; a component proof is integrated, and the gap entry is still declared. | Proof size | [Gaps](gaps.json.md), [output-call proof](docs/ecall-authentication-e.md) |
| Independent execution references exist; the outside auditor's acceptance is pending. | Verifier growth | [Gaps](gaps.json.md) |
| The theorem that turns the interactive protocol into a hash-based proof, with every loss counted, is not established. | Lead engineer with a security specialist | [Gaps](gaps.json.md), [compiler audit](docs/noninteractive-security-c.md) |

The two hash programs' instruction counts are no longer a declared gap: the restored behaviour proves them at the [4,096 request](docs/cycles-floor.md), and the [objection](CHECK-DISPUTE.md) asks the referee to rule on the check's line.

## Measurements on record

Each row names its own build and host. Compare numbers only within a row; the team credits no speedup across machines. [Release rules](review/plan.md).

| Build and host | Result |
|---|---|
| This release, [Intel Core i7-8700 sandbox with eight CPUs](docs/cycles-floor.md) | [Fifteen programs at the 4,096 request: 86 s total proving, proofs of 483,284 to 1,191,724 bytes, 155-byte keys, verification of 43 to 74 ms](docs/cycles-floor.md); Keccak [13.73 s and 1,084,924 bytes](docs/cycles-floor.md), Merkle path [45.16 s and 1,191,724 bytes](docs/cycles-floor.md). Stage costs unchanged from the build below, [by construction](release/rc9.md). |
| Current build, [Intel Core i7-8700 sandbox with eight CPUs and 16 GiB](docs/prover-profile-e.md) | [65,536 rows, 46,057 retired instructions; 72.79 s elapsed, 182.76 CPU s, 1,970,080 KiB peak, 1,010,164-byte proof, 155-byte key](docs/memory-construction-e.md). All controls pass. |
| Previous build, [same sandbox](docs/prover-profile-e.md) | [65,536 rows, 46,057 retired; 47.56 s elapsed, 149.47 CPU s, 1,592,336 KiB peak, 957,404-byte proof](docs/prover-profile-e.md). The memory repair since then costs time and bytes. |
| Older build, [AMD EPYC sandbox with eight CPUs and 16 GiB](docs/prover-profile-d-repaired.md) | [1,048,576 rows, 732,652 retired; 521.62 s elapsed, 2,074.36 CPU s, 6,842,108 KiB peak, 1,111,412-byte proof](docs/prover-profile-d-repaired.md). |
| Verifying that proof | [72.9 ms median, 16,864 KiB](docs/prover-profile-d-repaired.md), process start and parsing included. |
| Last passing record, [2026-10-27](RECORDS.md) | [2,552 cycles per second, 777,476-byte proof, 38.9 ms verify, 2,614,184 KiB](RECORDS.md). |
| Current build at a million rows and beyond | [Unknown](docs/SOUNDNESS-CURRENT.md). |

The current build's biggest costs are Virtual Spartan, the instruction lookup, the commitment scheme and the memory checks. Each alone exceeds the paper's whole budget, and so do [twelve stages in all](docs/prover-profile-e.md). The plan starts the rebuild with [two measured but unmerged gains](review/plan.md), one on Virtual Spartan and one on the commitment scheme, to be remeasured on one host.

## Build and rerun

Dependencies are vendored, so the build runs offline. The [library ledger](docs/library-choices.md) names each library, the alternatives rejected and the licence caveats. Native ARM measurements remain open. [Platform account](docs/handoff-before-20261031h.md). The 15-program control is one script. [Floor regime](docs/cycles-floor.md).

```sh
cargo build --release --offline --locked
scripts/check-all-guests.sh
python3 scripts/guest-instruction-floor.py 5
```

## Questions still open, by page

- Lead engineer, [gaps.json](gaps.json.md): the third-register gap is still declared while the [output-call proof](docs/ecall-authentication-e.md) is integrated. Is it closed, or what remains?
- Lead engineer, [release](release/rc9.md): which page will carry the outside verdict when it arrives, and the operator's reading of about 1,716 microseconds per instruction on drew-gtr-pro?
- Prover-speed team, [prover profile](docs/prover-profile-e.md): will the stage table be remeasured on this release's build, and on which host?

Terms are explained in the [glossary](glossary.md).
