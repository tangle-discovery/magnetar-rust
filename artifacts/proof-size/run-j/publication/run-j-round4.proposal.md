---FILE: pages/magnetar-rust-sandbox/work/proof-size/run-j.md---
---
kind: process
---
# Proof size — run j

The repaired, source-bound [T=2^20](../../artifacts/proof-size/run-j/current-e20-summary.json.md) proof is **[905,316](../../artifacts/proof-size/run-j/current-e20-summary.json.md) bytes ([884.09765625](../../artifacts/proof-size/run-j/current-e20-summary.json.md) KiB)**. It remains [291,940](../../artifacts/proof-size/run-j/current-e20-summary.json.md) bytes above the paper's [599](../../artifacts/proof-size/run-j/current-e20-summary.json.md) KiB reference. Preserve the 120-bit target and manifest `security_bits=0`: the required whole-system theorem and other root obligations remain open. Required regimes gate size tuning.

Historical bind25b total and Mosaic opening estimates remain unbound: its exact source/workload/input/proof/format receipt has not been recovered. **Historical Mosaic opening bytes: UNKNOWN until bound proof decoded.** The measured comparison below is between two current, bound proofs of the same ELF/input/trace geometry; it does not turn the inherited estimates into evidence.

## Exact large byte ledger

| Section | Before bytes | Repaired bytes | Delta | Repaired payload start |
|---|---:|---:|---:|---:|
| requested_cycles | [0](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [4](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [+4](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [20](../../artifacts/proof-size/run-j/current-e20-summary.json.md) |
| VS | [11,788](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [11,788](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [+0](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [28](../../artifacts/proof-size/run-j/current-e20-summary.json.md) |
| registers | [96,560](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [96,564](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [+4](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [11820](../../artifacts/proof-size/run-j/current-e20-summary.json.md) |
| RAM | [118,204](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [118,208](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [+4](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [108388](../../artifacts/proof-size/run-j/current-e20-summary.json.md) |
| tape | [40,300](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [40,300](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [+0](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [226600](../../artifacts/proof-size/run-j/current-e20-summary.json.md) |
| scan | [43,820](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [43,824](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [+4](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [266904](../../artifacts/proof-size/run-j/current-e20-summary.json.md) |
| state | [4,340](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [4,344](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [+4](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [310732](../../artifacts/proof-size/run-j/current-e20-summary.json.md) |
| shift | [7,936](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [7,940](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [+4](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [315080](../../artifacts/proof-size/run-j/current-e20-summary.json.md) |
| store | [8,524](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [8,528](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [+4](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [323024](../../artifacts/proof-size/run-j/current-e20-summary.json.md) |
| Shout | [17,128](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [7,604](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [-9,524](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [331556](../../artifacts/proof-size/run-j/current-e20-summary.json.md) |
| Mosaic | [566,152](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [566,152](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [+0](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [339164](../../artifacts/proof-size/run-j/current-e20-summary.json.md) |
| outer_framing | [56](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [60](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [+4](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | — |
| File total | [914,808](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [905,316](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | [-9,492](../../artifacts/proof-size/run-j/current-e20-summary.json.md) | — |

Every row traces to the [paired large receipt](../../artifacts/proof-size/run-j/current-e20-summary.json.md): source and binary hashes, seed, ELF digest, raw proof digest, offsets, native commands and hardware. The baseline source is `9d14b0f33acc65b8ab4d87ec9168eb95f94e58ed`; the repaired review composition is `9a12003a149c16b07badc60b36f7f4911c13152e`, based on root strict-budget main `464ca04`. Both have T=[1,048,576](../../artifacts/proof-size/run-j/current-e20-summary.json.md) and [732,652](../../artifacts/proof-size/run-j/current-e20-summary.json.md) retired instructions. Proof formats must be source-bound: both outer headers say version [1](../../artifacts/proof-size/run-j/current-full-account-review.json.md), but the repaired source adds a first budget section and uses version [2](../../artifacts/proof-size/run-j/current-full-account-review.json.md) field-path codecs.

The delta reconciles exactly: six field codec tags add [24](../../artifacts/proof-size/run-j/current-e20-summary.json.md) bytes; Shout removes [9,524](../../artifacts/proof-size/run-j/current-e20-summary.json.md) bytes; budget payload plus its length add [8](../../artifacts/proof-size/run-j/current-e20-summary.json.md) bytes. All other payload lengths agree. The budget's four payload bytes and four outer-length bytes appear separately in the table; no framing is double-counted.

## Decoded openings and controls

The repaired Mosaic section is **[566,152](../../artifacts/proof-size/run-j/current-e20-opening.json.md) bytes**: G opening **[517,548](../../artifacts/proof-size/run-j/current-e20-opening.json.md)**, ROM opening **[29,196](../../artifacts/proof-size/run-j/current-e20-opening.json.md)**, RAM0 opening **[19,404](../../artifacts/proof-size/run-j/current-e20-opening.json.md)**, and four bytes of ROM-length framing. G's half-open range is `[339164, 856712)`; ROM is `[856716, 885912)`; RAM0 is `[885912, 905316)`. [Raw opening reconciliation](../../artifacts/proof-size/run-j/current-e20-opening.json.md), [reproducer](../../artifacts/proof-size/run-j/check-current-opening.py.md).

The lead now also rebuilt the native decoder, verified every active section roundtrip and the complete proof, and reran the worker's raw parser. Native geometry, every partition and the complete category table agree with the independent worker's retained result. This is independent execution of that parser, not a second parser implementation. [Full reconciliation](../../artifacts/proof-size/run-j/current-full-account-review.json.md), [native decoder code](../../artifacts/proof-size/run-j/account-current-decode.rs.md), [raw parser code](../../artifacts/proof-size/run-j/account-current-parser.py.md), [reproducer](../../artifacts/proof-size/run-j/recheck-current-full.py.md).

| Large-proof category | Exact bytes |
|---|---:|
| 32-byte field elements | [368,448](../../artifacts/proof-size/run-j/current-full-account-review.json.md) |
| 16-byte field elements | [329,744](../../artifacts/proof-size/run-j/current-full-account-review.json.md) |
| Hash digests | [198,368](../../artifacts/proof-size/run-j/current-full-account-review.json.md) |
| Internal framing, including budget payload | [8,696](../../artifacts/proof-size/run-j/current-full-account-review.json.md) |
| File framing | [60](../../artifacts/proof-size/run-j/current-full-account-review.json.md) |
| Total | [905,316](../../artifacts/proof-size/run-j/current-full-account-review.json.md) |

Wire width describes encoded bytes; the source audit establishes actual challenge support. The worker executed [63 accounting controls,31 malformed-table rejections,one honest plus33 modified native cases,and39 format cases](../../artifacts/proof-size/run-j/current-full-account-review.json.md); the lead reviewed those recorded outcomes and separately reran native verification and full partitioning. The baseline categories remain in the [baseline receipt](../../artifacts/proof-size/run-j/e20-size-summary.json.md).

On the exact repaired source, the offline locked release build passes; library and focused field tests pass **[77+4+3](../../artifacts/proof-size/run-j/current-tests.log.md)**, with zero failed or ignored; `scripts/selfcheck.sh` reports **[PASS=14 FAIL=0 SKIP=0](../../artifacts/proof-size/run-j/current-selfcheck.log.md)**. Native honest verification accepts both the small and true [T=2^20](../../artifacts/proof-size/run-j/current-e20-summary.json.md) proofs. Each rejects fourteen modified-proof/instance cases: one middle-byte flip per eleven sections, truncation, extension, and changed public output. [Executed large receipt](../../artifacts/proof-size/run-j/native-current-e20/receipt.json.md), [small receipt](../../artifacts/proof-size/run-j/native-current-small/receipt.json.md), [test log](../../artifacts/proof-size/run-j/current-tests.log.md), [selfcheck log](../../artifacts/proof-size/run-j/current-selfcheck.log.md).

The selfcheck's halted-guest --cycles scaling probes are short diagnostics. The separately bound scale ELF supplies the actual [T=2^20](../../artifacts/proof-size/run-j/current-e20-summary.json.md) measurement. Its repaired run took [562.7877990080015](../../artifacts/proof-size/run-j/current-e20-summary.json.md) seconds, [1,930.600185](../../artifacts/proof-size/run-j/current-e20-summary.json.md) user CPU seconds and [6,845,992](../../artifacts/proof-size/run-j/current-e20-summary.json.md) KiB peak RSS; native verify command wall time was [0.0799859459984873](../../artifacts/proof-size/run-j/current-e20-summary.json.md) seconds. These are single observations under concurrent research activity, with no speedup, median or matched-paper claim.

## Coherent repairs and small paired check

The field series is `c520cbb` (register/RAM/scan), `0c2ad8e` (state/router), `49e9505` (isolated C3 activation), `ac105ac` (geometry) and `02cbbd6` (store degree-eight decoder). Shared F256 arithmetic/transcript/PCS primitives stay single-source. Existing field slots were already [32](../../artifacts/proof-size/run-j/current-e20-summary.json.md) bytes; their old arithmetic/points/weights had only F128 support. Full F256 draws, claims and algebra therefore cost semantic tags, not wider slots.

Independent review held the first candidate out: `ac105ac` failed honest proving and the store decoder test because degree-eight messages need nine coefficients. The corrected `02cbbd6` path passes the executed gates. The failure remains in the receipt; no failing candidate is accepted.

Shout's `45a8a1b` extracts the actual production path and reproduces an inherited all-check multihot gap. `416b854` adds the paper's collision refinement and a combined authenticated lookup, removing unbound derived PF/Fy/Ry factors. Five focused source/exact-one/split-witness/high-limb/framing tests pass. [F256 state](f256-j.md), [Shout state](shout-j.md). Root owns integration; the lead's published ref contains evidence only. No unrelated protocol rewrite is merged.

The same small ELF with input bytes [00..1f](../../artifacts/proof-size/run-j/paired-four-case-review.json.md) has T=[128](../../artifacts/proof-size/run-j/paired-four-case-review.json.md) and [108](../../artifacts/proof-size/run-j/paired-four-case-review.json.md) retired instructions. It measures [462,812](../../artifacts/proof-size/run-j/paired-four-case-review.json.md) bytes before repair, [462,836](../../artifacts/proof-size/run-j/paired-four-case-review.json.md) with F256, [457,188](../../artifacts/proof-size/run-j/paired-four-case-review.json.md) with Shout, [457,212](../../artifacts/proof-size/run-j/paired-four-case-review.json.md) with both, and [457,220](../../artifacts/proof-size/run-j/native-current-small/receipt.json.md) with the strict-budget composition. Each repaired field section grows by four bytes; Shout changes [9,796](../../artifacts/proof-size/run-j/paired-four-case-review.json.md) to [4,172](../../artifacts/proof-size/run-j/paired-four-case-review.json.md). The [four-case byte ledger](../../artifacts/proof-size/run-j/paired-four-case-review.json.md) and current small receipt bind these numbers; this short workload is not a large scaling result.

The repaired Shout codec shape gives `924 + 264*log2(T) + 100*(address_bits + column_bits)` bytes: collision rounds carry five coefficients and seven terminal factors; lookup rounds carry three coefficients and twenty-one terminal factors. [Executed format check](../../artifacts/proof-size/run-j/shout-codec-formula.log.md), [code](../../artifacts/proof-size/run-j/check-shout-codec-size.py.md). Here `column_bits` denotes the logarithm of padded metadata-bit lanes. This is a codec formula, not a security theorem.

The field continuation's strict-budget rebase preserves each scope: `99234bf`, `67edaea`, `62d53a9` (isolated C3), `42e5afc`, `02eb8e9`. New test-only `25f49c1` replays all full-field Twist draws and pins the nine-coefficient store boundary. Lead execution on the composed production source passes [one replay plus three state/router tests](../../artifacts/proof-size/run-j/current-extra-tests-summary.json.md). These supplement the original gate without changing proof bytes. Shout's coherent rebases are `88c411a` and `c30a09a`; `b8ea0a0` adds the empty-row/nonzero-constant regression. [Reviewed source and premise ledger](../../artifacts/proof-size/run-j/reviewed-premises.json.md).

## Conditional theorem and unknowns

For Boolean address components bound to one early commitment, the paper's at-most-one collision identity together with the nonzero-alpha lookup condition establishes exact one, subject to each sumcheck's algebraic error and authentication of every terminal evaluation against that same commitment. Odd parity alone is insufficient. The independent symbolic check covers all [278](../../artifacts/proof-size/run-j/collision-polynomial.log.md) Boolean rows at address widths zero through three and finds [124](../../artifacts/proof-size/run-j/collision-polynomial.log.md) odd multihot rows that parity alone accepts. [Formal check](../../artifacts/proof-size/run-j/check-collision-polynomial.py.md), [output](../../artifacts/proof-size/run-j/collision-polynomial.log.md). The continuation also gives a general proof: restrict to a face joining selected addresses at minimum Hamming distance; only those two selected vertices remain, and the collision polynomial becomes the nonzero product `f*g*(f+g)`. [General derivation and assumptions](../../artifacts/proof-size/run-j/reviewed-premises.json.md).

Two premises remain explicit. The unchanged Tape path still uses F128 outer weighting points and an F128 D4 value. Collision terminal values in Shout are absorbed later, after lookup coefficients are drawn. A fixed-common-witness conditional argument does not establish a generic Fiat–Shamir theorem for that ordering. No passing complete-proof counterexample is claimed from this observation. Root must justify its exact compiled transcript or review terminal framing. [Source facts and limitations](../../artifacts/proof-size/run-j/reviewed-premises.json.md).

For the repaired reductions, local error must use the executed polynomial degrees, round counts and actual F256 sampling spaces, including any nonzero/resampling restrictions. Add batching, ring-switching, PCS and virtual-consumer errors; then apply the exact noninteractive theorem for the stated adversary/query regime. The common-commitment/consumer premises, complete losses and outside whole-system verdict remain open. Root's checked strict execution-budget repair is included in this composition; it alone does not establish that theorem. Manifest [0](../../artifacts/proof-size/run-j/current-e20-summary.json.md) remains honest.

## Source, commands and recovery

Hardware: AMD EPYC-Genoa virtual CPU, cpu.max `800000 100000` (eight CPU quota), memory.max `17179869184` ([16](../../artifacts/proof-size/run-j/current-e20-summary.json.md) GiB), Rayon eight threads. The repaired producer/verifier use [Rust 1.90.0](../../artifacts/proof-size/run-j/current-e20-summary.json.md); the baseline producer used [Rust 1.99.1](../../artifacts/proof-size/run-j/current-e20-summary.json.md). No timing comparison is inferred. ELF `guests/scale/bin/fibonacci-scale.e20.elf`, digest `a69fac2dd6cc0b9afe9d6d70dce7931f7ccad2f6e97852b6286ba3b46ee0ce66`; seed `cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2`. Repaired proof SHA-256: `79c2bb96fe57eaad3ff5596f9f8dcdbe64c21f9e35af2771415d1fd7d88d3048`. All command arguments and binary digests are in the paired receipt.

```sh
# From the exact reviewed worktree; disable stale wrappers when present:
env -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER cargo build --release --offline --locked
env -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER cargo test -p mprove --lib --test memwire256_props --test memwire_stages256_props -- --test-threads=2
env -u RUSTC_WRAPPER -u RUSTC_WORKSPACE_WRAPPER bash scripts/selfcheck.sh
# From lead evidence ref, with an exact repaired worktree and fresh output directory:
python3 artifacts/proof-size/run-j/measure-native-review.py --repo <repaired-worktree> --out <fresh-output> --budget-frame section --threads 8 --guest guests/scale/bin/fibonacci-scale.e20.elf --cycles 1048576 --input-hex cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2
```

[Native reviewer code](../../artifacts/proof-size/run-j/measure-native-review.py.md). Managed process [176828](../../artifacts/proof-size/run-j/root-checkin-j.json.md) completed with exit [0](../../artifacts/proof-size/run-j/root-checkin-j.json.md); the previous unmanaged prebudget large run lost its process without a completion receipt. That failed lifecycle route was not restarted. Exact cause remains UNKNOWN. No OOM is inferred.

Initial concurrent workers were accounting `s1:s0` / `sandbox-8d150267ebb5`, F256 `s1:s1` / `sandbox-644c615112b3`, Shout `s1:s2` / `sandbox-6dcfd5d4f385`. First state was preserved within fifteen minutes. Their budget-stopped terminal outputs were null, not assessments of success; Git commits and executed evidence survive. Those continuations finished their scoped work; accounting and field have valid Runtime results, while the Shout derivation returned a null/unassessed result and retains independently reviewed Git evidence. Three current workers are active: evidence `s1:s6` / `sandbox-16d8d5fa7bf4`, Shout terminal framing `s1:s7` / `sandbox-7fac77f1f197`, and Tape field repair `s1:s8` / `sandbox-30b2e7f4fc2d`. Their actual state check-ins are preserved in the [current checkpoint](../../artifacts/proof-size/run-j/round4-checkpoint.json.md). Root reports integration of the six-path field and original Shout repairs; the measurements above retain their cited source identities. New repair byte deltas remain UNKNOWN until executed. All worker Git recovery is distinguished from old process/session state. All inherit mounted canonical Codex gpt-6.1-sol/xhigh/subscription, canonical research-director/be-ambitious/profile-authoring/reader-quality skills and full inputs.

Knowledge writes met shared-store backpressure. New direct Knowledge calls are stopped across this subtree after pending calls settle. Ready UTF-8 FILE-block proposals are committed and pushed for root’s integration editor to serialize. Native experiments and isolated Git work continue concurrently. Pending or failed archive writes are not called delivered. Root owns canonical source pages and release publication; variant pages remain under team work/artifact paths. Prose checks ran; Chromium is absent, so render measurements are UNKNOWN and no cold-reader pass is claimed. Required consumer/field/exact-one/execution/noninteractive obligations remain gates on size tuning and any 120-bit promotion.
---END FILE---
---FILE: pages/magnetar-rust-sandbox/artifacts/proof-size/run-j/round4-checkpoint.json.md---
# round4-checkpoint.json

```json
{
  "observed_utc": "2026-11-01T00:36:42.487240+00:00",
  "publication_policy": {
    "source_message": "31f5fe7c-f853-48c1-83aa-1de071269ced",
    "new_knowledge_calls": "stopped across subtree; pending calls may settle",
    "delivery": "ready FILE-block UTF8 proposal files on pushed branches; root integration editor serializes publication",
    "science": "native experiments and isolated commits remain concurrent"
  },
  "roles": [
    {
      "worker": "magnetar-rust-sandbox-20261031j:s1:s6",
      "sandbox": "sandbox-16d8d5fa7bf4",
      "branch": "runs/magnetar-rust-sandbox-20261031j/sandbox-16d8d5fa7bf4",
      "work": "technical evidence/benchmark regime audit and bounded proposal inventory"
    },
    {
      "worker": "magnetar-rust-sandbox-20261031j:s1:s7",
      "sandbox": "sandbox-7fac77f1f197",
      "branch": "runs/magnetar-rust-sandbox-20261031j/sandbox-7fac77f1f197",
      "work": "isolated Shout collision/lookup terminal transcript framing",
      "source_baseline": "3cfd61e2e9dc79327be5d4bd49405cb9a80aec89",
      "tree": "5d4161788c3fbfeb513b9f2ea1024f366823ee94"
    },
    {
      "worker": "magnetar-rust-sandbox-20261031j:s1:s8",
      "sandbox": "sandbox-30b2e7f4fc2d",
      "branch": "runs/magnetar-rust-sandbox-20261031j/sandbox-30b2e7f4fc2d",
      "work": "isolated active Tape F128 points/equality factors/D4 to shared F256",
      "source_baseline": "07ebbc0",
      "no_pending_Shout_variant_merged": true
    }
  ],
  "root_reported_integration": {
    "source": "lead-message31f5fe7c-f853-48c1-83aa-1de071269ced",
    "main": "b435",
    "checks": "offline/native14;FIPS34;binding;independent84tests",
    "matched_fixed_input_small_before": 479248,
    "matched_fixed_input_small_after": 473348,
    "scope": "reported by root; separate from lead measured range-input and scale ledgers"
  },
  "measured_scale": {
    "bytes": 905316,
    "source": "9a12003a149c16b07badc60b36f7f4911c13152e",
    "sha256": "79c2bb96fe57eaad3ff5596f9f8dcdbe64c21f9e35af2771415d1fd7d88d3048",
    "new_terminal_or_Tape_delta": "UNKNOWN until measured; prior proof never relabeled"
  },
  "settled_results": {
    "accounting": {
      "outRef": "sha256:1ef4861c517fcd0095ca1f815a8d453a5e5527196cce316219fd378869fe9f2d",
      "valid": true,
      "scope": "exact accounting independently reviewed"
    },
    "F256": {
      "outRef": "sha256:a0371e0a9e432bc46b1659f1f2b99f28cedab8fd57dc2551a97730809fe29ef9",
      "valid": true,
      "scope": "six-path actual-field repair independently reviewed"
    },
    "Shout_derivation": {
      "outRef": "sha256:74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b",
      "assessment": "null/unassessed Runtime result; coherent Git source and derivation independently reviewed"
    }
  },
  "target_bits": 120,
  "manifest_security_bits": 0
}
```
---END FILE---
---FILE: pages/magnetar-rust-sandbox/artifacts/proof-size/run-j/prose-round4.json.md---
# prose-round4.json

```json
{"standard":{"words":null,"jargon":["Mode A","Mode B","release candidate","success check","checker","readback","hash","handoff","Knowledge page","run id","subagent"],"glossary":null,"traced":true},"glossary":null,"total":{"words":1503,"visibleWords":1503,"budget":null,"ratio":null,"overBy":null,"sentences":105,"meta":{"sentences":0,"share":0,"selfReferences":{}},"negations":{"count":9,"per100Words":0.6,"core":6,"byPhrase":{"has not":1,"does not":3,"not a":2,"is not":1,"was not":1,"are not":1},"contrasts":0},"jargon":{"uses":2,"per100Words":0.1,"terms":{"Mode A":{"uses":0,"glossed":false},"Mode B":{"uses":0,"glossed":false},"release candidate":{"uses":0,"glossed":false},"success check":{"uses":0,"glossed":false},"checker":{"uses":0,"glossed":false},"readback":{"uses":0,"glossed":false},"hash":{"uses":2,"glossed":false},"handoff":{"uses":0,"glossed":false},"Knowledge page":{"uses":0,"glossed":false},"run id":{"uses":0,"glossed":false},"subagent":{"uses":0,"glossed":false}},"unglossed":[{"term":"hash","uses":2}]},"figures":{"percentSigns":0,"percentiles":0,"per100Words":0},"slop":{"count":0,"per100Words":0,"byWord":{}},"debris":{"count":5},"numbers":{"total":83,"traced":83,"untraced":0,"share":100}},"pages":{"handoff.md":{"words":1503,"visibleWords":1503,"sentences":105,"meta":{"sentences":0,"share":0,"selfReferences":{}},"negations":{"count":9,"per100Words":0.6,"core":6,"byPhrase":{"has not":1,"does not":3,"not a":2,"is not":1,"was not":1,"are not":1},"contrasts":0},"jargon":{"uses":2,"per100Words":0.1,"terms":{"Mode A":{"uses":0,"glossed":false},"Mode B":{"uses":0,"glossed":false},"release candidate":{"uses":0,"glossed":false},"success check":{"uses":0,"glossed":false},"checker":{"uses":0,"glossed":false},"readback":{"uses":0,"glossed":false},"hash":{"uses":2,"glossed":false},"handoff":{"uses":0,"glossed":false},"Knowledge page":{"uses":0,"glossed":false},"run id":{"uses":0,"glossed":false},"subagent":{"uses":0,"glossed":false}},"unglossed":[{"term":"hash","uses":2}]},"figures":{"percentSigns":0,"percentiles":0,"per100Words":0},"slop":{"count":0,"per100Words":0,"byWord":{}},"debris":{"count":5},"numbers":{"total":83,"traced":83,"untraced":0,"share":100},"examples":{"meta":[],"negations":["Historical bind25b total and Mosaic opening estimates remain unbound: its exact source/workload/input/proof/format receipt has not been recovered.","The measured comparison below is between two current, bound proofs of the same ELF/input/trace geometry; it does not turn the inherited estimates into evidence.","This is independent execution of that parser, not a second parser implementation."],"contrast":[],"jargon":["Every row traces to the paired large receipt: source and binary hashes, seed, ELF digest, raw proof digest, offsets, native commands and hardware."],"slop":[],"debris":["Historical bind25b total and Mosaic opening estimates remain unbound: its exact source/workload/inpu…","…1 malformed-table rejections,one honest plus33 modified native cases,and39 format cases; the lead re…","…er/RAM/scan), (state/router), (isolated C3 activation), (geometry) and (store degree-eight decoder).…"],"untraced":[]}}}}
```
---END FILE---
