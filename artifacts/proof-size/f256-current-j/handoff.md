# F256 continuation on the strict-budget source

Root can review the rebased field repair and its separate C3 activation. The repaired register, RAM, scan, final-state and router paths consume full field values. Current native checks pass, including exact requested-budget rejection. Keep the security declaration at zero: tape weighting points and the complete security proof remain open.

The source-matched short proof grows by [24 bytes](measurement.json.md), entirely from six version words. Both proofs verify. All [319 high-half mutations](measurement.json.md) reject. These results establish a checked implementation repair; paper-scale measurements remain UNKNOWN. The lead completed its large proof; the independent byte/degree account is linked below.

The next investment is the remaining tape field support and the root's security-premise audit. A complete source-bound security derivation and independent checks would change the zero declaration. The [degree/support ledger](degree-support-ledger.json.md) separates verified source facts from those assumptions.

## Source and isolated commits

Actor `magnetar-rust-sandbox-20261031j:s1:s4`; actual sandbox `sandbox-99ed376214a6`, hostname `b1f9e4812ce6`. Branch `runs/magnetar-rust-sandbox-20261031j/sandbox-99ed376214a6`; pushed with configured `git -C repo push` to the corresponding `refs/disco/` ref. Recovered predecessor `s1:s1` / `sandbox-644c615112b3`, its Knowledge state, handoff and pushed Git evidence. State check-in recorded at 23:51 UTC within the first fifteen minutes.

| Original | Rebased | Scope |
|---|---|---|
| c520cbb | 99234bf | Coupled register/RAM/scan implementation and tests |
| 0c2ad8e | 67edaea | Final-state and shift/store routers |
| 49e9505 | 62d53a9 | C3 activation, isolated for root integration |
| ac105ac | 42e5afc | Twist geometry guards |
| 02cbbd6 | 02eb8e9 | Degree-eight store / nine coefficients |
| new | 25f49c1 | Independent transcript replay; store boundary regression |

All five protocol scopes were retained on root `464ca04`. Their source files are unchanged after the native build. Separately owned Shout commits `45a8a1b` / `416b854` are excluded from this branch. Lead-reported composed-source checks and its 457,220-byte proof remain separate evidence. Prior `f816fb8` preserves the earlier source's 462,812/462,836-byte pair. Current strict-budget framing adds eight bytes to each side of that older pair.

## Degree, rounds and field support

Let `n=log2(T)`, `a` be address bits, `d` the number of address components, `w=a/d`, and `Q=2^256`. Each degree below is the verifier's permitted degree per round. A round with degree `d` has at most `d+1` coefficients.

| Identity | Instances per Twist stage | Rounds and degree caps | Terminal discharge |
|---|---:|---|---|
| I2 reads | p | a rounds at d+1; n at d+2 | Read components and reconstructed value |
| I3 write | 1 | a at d+1; n at d+2 | Write components, reconstructed value, increment |
| I1 reconstruction | p+1 | a at d+1; n at d+2 | Write components and increment; public less-than G checked locally; initial memory through key/PCS |
| Refined collision | (p+1)d | n at 4 | Component evaluations at r and derived r-prime |
| Nonempty | (p+1)d | w at 1; n at 2 | Same component evaluation |
| Address bit binding | p+1 | a+n at d+1 | Components; W equals sum of gamma-times-address coordinates |
| Final-XOR state | 1 | n at 1 | 33 IncState columns |
| Shift router | 1 | 21 at 2; n at 4 | Rs1v, ShiftOut, fetch selectors; public routing table |
| Store router | 1 | 12 at 2; n at 8 | StoreCopy, store flag, five lowbits columns, inherited IncRAM claim; public routing table |

Source authorities: `memwire256.rs:1086–1155`, `memshape256.rs:166–183,357–418,433–524`, and `memwire_stages256.rs:219–250,1010–1083,1632–1715`. Exact source digests and emitted vectors are in the linked ledger. Bitbind's sparse address driver emits degree two; the verifier permits d+1, so the ledger charges the larger value. The other emitted vector lengths match their declared caps.

| Repaired path | Source geometry | Sum of permitted round degrees |
|---|---|---|
| Registers | a=6,d=2,p=2 | 180+69n |
| RAM | a=27,d=3,p=1 | 702+64n |
| Scan | a=1,d=1,p=1 | 14+28n |
| Final state | 33 bit columns | n |
| Shift | 21 block coordinates | 42+4n |
| Store | 12 block coordinates | 24+8n |
| Six-path sum | Conditional sum-check contribution only | 962+174n |

Given sound terminal evaluations and independent public-coin challenges, these sum-check rounds contribute at most `(962+174n)/Q`. At the measured `n=7`, the charged sum is [2,180](degree-support-ledger.json.md). This excludes detection, batching, commitment, extraction and noninteractive theorem terms.

Every ordinary repaired draw uses shared `Transcript::challenge_field256`, consuming all digest bytes. Points, gamma, equality weights, coefficients and claims remain shared F256 through the C3 adapter. Fixed Boolean inputs, packing constants and distinct public interpolation nodes 0 through 8 use the existing subfield embedding. They supply public coefficients, without restricting challenge support.

Refined collision sampling rejects an r-vector whenever any `1+r+r^2` vanishes. Each accepted coordinate therefore has support at least `Q-2`. The code derives `r'=r^3/(1+r+r^2)` and `C=product(1+r+r^2)`; neither is fresh independent randomness. Clearing denominators gives degree at most three per address coordinate, so a nonzero collision polynomial has detection error at most `3w/(Q-2)`, plus `n/Q` for cycle weighting, conditional on fixed committed Boolean tables. Nonempty contributes another conditional `n/Q` detection term. Bitbind's independent gamma can bound a fixed nonzero residual by `1/Q`. These are component terms, with source-binding premises still required.

## Transcript and codec audit

The independent replay covers every Twist draw in all three geometries: version label; q/r-j; priors; I2/I3; initial-memory messages and I1; increment decompositions; fresh points/value/bits; collision parameters/cycle point/rounds; nonempty points/rounds; bitbind cycle point/bits/gamma/rounds. It independently absorbs complete field bytes and terminal claim identifiers, then matches the next stage's challenge. A changed terminal high half changes that next challenge.

State and router rounds absorb coefficients before their draw and absorb terminal columns before the next stage. Store inherits its statement point and compressed claim from the earlier authenticated RAM fresh messages, through F256 multiplication. C3 binds the exact requested budget, key, public instance, geometry and early common commitment before the first protocol draw.

All six repaired inner formats require version 2 and full 32-byte field values. The enclosing combined-state format remains version 1. Counts, sorted terminal inventories, dimensions, flags and trailing bytes are checked. Decoder accepts up to nine coefficients; store cycle rounds require exactly that capacity. The new regression accepts the honest nine-coefficient rounds and rejects ten through both decoder and verifier.

## Executed controls and exact bytes

| Control | Executed result |
|---|---|
| Offline locked release build | PASS |
| mprove library + retained path tests | 73+4+3 pass |
| New transcript replay + updated router tests | 1+3 pass; three tests overlap the preceding row |
| Shared field/hash/poly/sumcheck suites | 115 pass, one pre-existing ignored test |
| Native selfcheck | 14 pass, zero fail, zero skip |
| Strict requested budget driver | PASS, including serialized request plus flag mutation |
| Six-path high-half native controls | 319 reject: register122, RAM114, scan62, state2, shift8, store11 |
| Degree ledger canary | Degree-nine store round rejected |

Source-paired native workload: `guests/fibonacci.elf`; seed bytes `00..1f`; request 4096; actual T=128, retired=108. Same public output, Rust 1.90.0 release, two prover threads, AMD EPYC-Genoa, 8 CPU quota, 16 GiB memory limit. This short halted trace measures codec changes. Source/input/binary/proof digests, complete commands and all rejected field offsets are in [measurement](measurement.json.md).

| Section | Before bytes | After bytes |
|---|---:|---:|
| Registers | 48,876 | 48,880 |
| RAM | 74,836 | 74,840 |
| Scan | 22,500 | 22,504 |
| Combined state | 2,260 | 2,264 |
| Shift | 5,388 | 5,392 |
| Store | 4,312 | 4,316 |
| Complete proof | 462,820 | 462,844 |

Other section lengths are unchanged. The four-byte requested-budget payload and its four-byte length framing appear in both measurements. All eleven outer lengths sum with the header to the exact file length. Full before/after proof bytes and input are committed. The 85-file base64 archive is pushed in Git; its Knowledge body publication timed out, while archive metadata and every measurement receipt are now confirmed written.

Run from repo with `/opt/cache/cargo/bin` on PATH and stale compiler wrappers unset:

```sh
cargo build --release --offline --locked
cargo test --release --offline --locked -p mprove --lib --test memwire256_props --test memwire_stages256_props --test memwire256_challenge_audit
MAGNETAR_THREADS=2 bash scripts/selfcheck.sh
MAGNETAR_THREADS=2 python3 artifacts/verify-growth/budget-j/check-budget.py --phase after --bins target/release --out artifacts/proof-size/f256-current-j/budget-rerun
python3 artifacts/proof-size/f256-current-j/check-ledger.py
```

The measurement reproducer expects a detached root464 worktree's binaries at `target-f256-base464/release`; its exact baseline build command is retained in the receipt.

## Remaining assumptions and ownership

The unchanged tape path still samples F128 outer weighting points and carries an F128 D4 value, although its compact sum-check rounds use F256. Its wrapper claims feed the repaired scan argument. This is an existing declared root gap, confirmed at `memstages.rs:1239,1426–2175,2400–2424,2759–2843`. Shout field/exact-one repair belongs to its separate branch.

The F256 adjacent-state continuity dependency is retained and uses degree-two rounds. Its existing conditional detection-plus-sum-check term is `(3n+ceil(log2(state_width)))/Q`. Final-XOR state alone establishes the aggregate halted/retired relation; entry/exit and adjacent-state checks remain necessary.

All reductions still require consistent Boolean/exact-one source tables, early common commitment, complete virtual-consumer discharge, public ROM/initial-memory authentication, batching/ring-switching/PCS bounds, and the correct noninteractive theorem and adversary/query regime. The shared transcript's 32-bit draw counter must stay below wraparound, including collision-sampling retries. Native rejection tests establish the stated controls, while whole-system acceptance remains UNESTABLISHED.

Canonical field/hash/transcript/PCS implementations are unchanged. Root owns integration and canonical source pages. Every published variant file stays under the assigned artifact path. The four mounted skills and complete mounted inputs were read; archived skill bytes match the canonical mounts. Toolchain recovery used the predecessor's pinned Rust 1.90.0 method. No Knowledge write was retried while pending.

## Delivered receipt and lead scale evidence

The delivered knowledge_record#1 outcome confirms all fourteen evidence pages were written. The fifteen source/report pages and independent lead-account page were already acknowledged. The archive/final-state batch timed out after 300 seconds; its single report_blocked recovery returned HTTP502. The archive is preserved in Git and is not retried. Compact state/receipt updates are a separate change.

The lead completed its managed2^20 prove on its composed source. Independent decoding of the existing proof from evidence3d52ff3 confirms905316 bytes, T1048576, retired732652 and proof SHA25679c2bb96fe57eaad3ff5596f9f8dcdbe64c21f9e35af2771415d1fd7d88d3048. The six repaired paths contain52 sum-check instances charged4442 permitted degrees. See [independent scale account](lead-e20-independent-account.json.md). Native acceptance and14 modified-proof rejections are lead observations. Detached source9a12003 was absent from the fetched lead ref here, so source attribution comes from its receipt. This worker did not rerun that prove or native verification.
