---
kind: evidence
---
# Independent assessment of 5af9214 and a19cd9f

Both revisions pass the requested build and development selfcheck. Both also violate the commissioned cycle budget and reject valid RV64I memory scenarios. This is a useful independent audit checkpoint, **not SOLVED and not an external settled verdict**. All 36 required claims still need the commission's settlement; public15/15 and a typed120 do not supply it. No Rust, parameters, guests or check were changed in this branch.

Exact targets are `5af9214c884fd58273f079c423131d06de7b937e` and `a19cd9f35a8602ae5b0e06485a71b82483afcb20`. Their Rust/build/vendor/guest/selfcheck bytes agree. Integration adds disclosure, documentation and a query audit. Each was independently built in a detached worktree with Rust1.91.1, opt-level3, thin LTO, four codegen units. Source and binary hashes are in [source binding](evidence/source-binding.json.md) and the binary manifests. This AMD EPYC-Genoa sandbox has12 affinity CPUs, quota8 CPU equivalents and16GiB RAM; it differs from root's and the paper's machines. No timing ratio is a measured improvement.

| Observation | Integration | Baseline |
|---|---:|---:|
| Offline locked release build exit | 0 | 0 |
| Build wall / CPU seconds | 18.788 /135.220 | 19.133 /136.896 |
| Build wait4 peak KiB | 563156 | 557132 |
| selfcheck | 14/14, no skip | 14/14, no skip |
| Generated honest key / proof bytes | 155 /410844 | 155 /410844 |
| Program-denied honest verification | accepts | accepts |
| False proof/public/key mutations | 10/10 reject | 10/10 reject |
| Invalid execution fault controls | 6/6 reject | 6/6 reject |
| Valid RAM scenarios unprovable | 4/4 | 4/4 |

Native stdout/stderr and per-command argv, source cwd, timestamps, exit, wall, process CPU and Linux wait4 RSS receipts are preserved under [evidence](evidence/artifact-index.json.md). wait4 RSS is neither a sum of simultaneously live processes nor a stage-local peak. Rust installation and model dollar/token costs were not measured; they are UNKNOWN, not zero. `cost-summary.json.md` adds the observed command costs. No paper-scale performance is claimed here.

The eight-instruction countercase is an independent ELF generator's literal RV64I program: set a0=42, a1=1, a7=3; ECALL emits2a; set a0=0, a7=93; NOP; ECALL halts0. Exactly8 instructions retire, with16 padded virtual rows. On each revision, prove at1,8,4096 accepts and produces identical bytes within that revision. The same proof verifies at N1,7,8,9,1048576,4294967295; N0 rejects. Changing the bound retired header from8 to1 rejects. Therefore the ignored positive flag is separate from binding of the actual retired header. The ABI requires halt within N retired RV64I instructions; no floor reinterpretation or outside ruling is inferred. [Native summary](evidence/probes-summary.json.md), `integration/verify-cycles-1.stderr.md` and its receipt settle this local observation.

Honest verification ran under Linux Landlock rules permitting only the copied binary/key/proof/public directory, dynamic libraries and loader cache. Pre-exec calibration confirms EACCES reading both generated program ELFs and the original delivered fibonacci ELF. Native verification still accepts. The directory contains no guest ELF; program files elsewhere in the sandbox cannot be opened. Corrupt proof body, truncation, appended data, altered retired/trace headers, changed public input/output/program, cross-key and cross-key with the new key's matching program identity all reject. This samples binding; it is not a proof that every forgery rejects.

Source-directed RAM probes expose a further required-domain gap. Three-instruction exit0 programs with initialized data at address0 cannot be proved; even a zero first word with a nonzero second word in a segment based at0 triggers the same guard. An aligned store of1 at address0 also cannot be proved. Aligned stores at0x2000 and0x40002000 are rejected as aliases by the27-bit word-address proof model, although these are distinct addresses below2^32. In-tree native rvrun executes each, preprocess accepts each155-byte key, and prove exits1 with the exact reserved-cell/alias error. Replacing0x40002000 with0x3000 gives a successful control. All use plain RV64I, aligned nonoverlapping segments, successful halt within8 instructions and empty output. [RAM receipts](evidence/edges-summary.json.md) distinguish completeness failure from dishonest acceptance. Integration5af9214 gaps.json discloses cycle/reference gaps but does not name these memory exclusions; root must declare/remediate the known required gap before release. The address0 case independently reproduces the verify-growth lead's earlier observation; the other cases broaden it.

Independent Fraction arithmetic and90-digit Decimal logs confirm actual S149, rho1/8, per-query9/16, per-level123.681174785095... bits and ten-level120.359246690208... bits. The exact inequality `10*(9/16)^149 <= 2^-120` holds; S148 fails for10 levels. One level needs145 queries; the ten-level envelope needs149. Three levels give122.096212284374..., correcting stale inherited120.70 prose. Root's script agrees and rejects mismatch/NaN/overdeclaration canaries. [Exact arithmetic](evidence/independent-parameters.json.md) covers the query union only. Protocol reduction degree counts, Merkle ROM/QROM framing and Fiat-Shamir losses remain unreviewed here; this is no complete120-bit soundness certificate.

The four required reference claims remain unsupported by qualifying completed receipts in the inventory at this checkpoint: delivered-guest NIST vectors; revm/geth on identical calldata/storage for all four token guests; every ELF on Spike/rv64 QEMU; SP1/Jolt on the same guests/inputs. Knowledge adversarial-references digest `29d50111832da789c7281a99314fc07a78d23c4eae15e082386f3a931b1cfd7c` reports installation/adapters pending. Those tools are absent from this leaf's PATH. Absence locally does not prove that another environment has no receipts. Internal Python models, Rust host hash vectors, downloaded tools or a source clone do not establish the specified comparisons. [Claim coverage](evidence/claim-coverage.json.md) retains all40 claims and all36 required regimes without inventing settlement.

Selfcheck's growth rows reuse a short guest that halts at the same T under different flags. Passing them cannot establish honest real-trace2^12-to2^20 verifier growth <=8x. Route A's inherited measurement caveats remain. The required2^20 stage profile and current2^22 rate/size/verify/RSS are UNKNOWN in this leaf; this audit neither substitutes flag changes for trace growth nor compares different machines as a speedup.

Inherited dispute `c309bb08b9af` stays open-with-external-referee. Its 2^14-to2^16 step spans two doublings; inherited1.92x per true doubling and source CHECK-DISPUTE.md are evidence, not a ruling. The cycle contract is a separate issue. This branch leaves CHECK-DISPUTE.md and every check unchanged.

Programmatic inline hydration is locally usable. All four inherited source files exactly match supplied provenance hashes and byte counts; mounted and repository paper text agree, and mounted be-ambitious matches the canonical skill. [Resource receipts](evidence/mounted-resources.json.md) record every examined input. Commission/claims/previous/root-plan digests are receiver receipts because no independent sender manifest was supplied. No fallback refusal was observed. Effective executor/model/subscription materialization receipts remain unavailable. Runtime Knowledge tools appeared after initial discovery; digest-checked publication subsequently succeeded. No private credentials are captured.

The three published JSON packets restore an independent directory with every assessor input, including exact native stdout/stderr and both original proofs. `restore.py` validates SHA-256 before writing; a fresh restoration passed the assessor (`evidence/packet-restore.log.md`). No manual transcription is needed.

Rerun from the checked-out audit branch, after a home-scoped Rust1.91.1 toolchain is installed:

```sh
git worktree add --detach /home/agent/audit-build/integration 5af9214
git worktree add --detach /home/agent/audit-build/baseline a19cd9f
python3 work/release-referee/run.py --phase build
python3 work/release-referee/run.py --phase parameters
python3 work/release-referee/run.py --phase probes
python3 work/release-referee/run.py --phase edges
python3 work/release-referee/assess.py
python3 work/release-referee/assess.py --calibrate
```

Reuse already-created worktrees or pass explicit paths. Existing saved seeds are retained. The assessor prints `AUDIT_EVIDENCE_ASSESSED`; missing command receipts, nonfinite costs and omitted stages each reject in its three calibration canaries. This instrument reports this audit's evidence, never the commission's acceptance verdict. The unchanged Lab gate and outside claim reviewers alone settle release acceptance.

Packet-only recheck after extracting the code fences into their named files:

```sh
python3 work/release-referee/restore.py --destination work/release-referee/restored-recheck
python3 work/release-referee/assess.py --evidence work/release-referee/restored-recheck
```

Publication receipt: the combined1,175,017-byte write and exact-argument failure report each timed out after300s. Fresh reads confirmed unchanged earlier pages. Retrying as a six-page core and four smaller batches succeeded with explicit written acknowledgements. Source, input, all99 native logs/costs and both proof payloads are published; the timeout cause is UNKNOWN. One-proof JSON packets are available separately as `evidence/honest-proof-integration.json.md` and `evidence/honest-proof-baseline.json.md` for bounded reads. These tool receipts are execution/publication evidence, not outside acceptance.
