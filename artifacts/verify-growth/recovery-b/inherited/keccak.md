---
kind: evidence
---
# Keccak recovery a: 5081 instructions, budget still fails

Keccak budget pass=FAIL; current counted instructions=5081

The initial admission was recorded as `Keccak budget pass=UNKNOWN; current counted instructions=5535` before remeasurement. The new native result improves the optimized incumbent by454instructions (8.20%) and still exceeds the fixed4096 ceiling by985. This is partial correctness/diagnostic progress, not acceptance, an ISA lower bound, or a full-system security claim.

Worker magnetar-rust-sandbox-20261101a:s6:s0 in sandbox-1eb949bf80b9; branch runs/magnetar-rust-sandbox-20261101a/sandbox-1eb949bf80b9. Started from root e51a5ba, fetched refs/disco/magnetar-rust-sandbox-20261101a/*, adopted exact optimized Keccak da8358f and old sandbox-a576392af63d/e664b94 receipts. This independently allocated sibling recovery does not resume old live s3. Native session01a1951b-92a5-7751-b095-9ac1914bb6e3, retained-session-89ea9e26a4004d9a3311c6fbcc4fa499c8e8da8d2af716e71f730274540cbb1e. [Admission, first tool action and mount hashes](../../artifacts/verify-growth/recovery-a/keccak/admission.json.md) retain exact provenance; [canonical profile](../../artifacts/verify-growth/recovery-a/keccak/canonical-profile.json.md) is codex/openai/gpt-6.1-sol/xhigh/subscription. Effective composed materialization receipt remains unavailable; no descendants spawned. Host and cgroup are in every native receipt.

Frozen candidate commit `fc40b042adda6422714b62203b9837d33a95c95f`, published through the configured disco ref above. [Check-in receipt](../../artifacts/verify-growth/recovery-a/keccak/checkin.json.md) records native identity and the repository-local git-author repair. The following documentation-only checkpoint preserves this receipt; source and ELF bytes remain those of the frozen candidate.

## Candidate and measurement

The candidate retains all24 rounds, plain RV64I, fixed32-byte seed in lanes0..3 and the exact full200-byte state output ABI. It uses the six-lane complement representation {1,2,8,12,17,20}; Chi selects AND/OR/NOT identities in that domain. Pi changes the generator's lane-to-register map instead of executing a register cycle shuffle. x2 is rebased to the public round-constant page, which permits one constant load per round; the two spill locations are writable non-executable memory. Seed-dependent state is computed at runtime. Only the 24 public round constants are tabulated. Round0 specializes the mandated zero lanes.

| Arm | Native retired instructions | Full output | 4096 |
|---|---:|---|---|
| Exact optimized da8358f incumbent | 5535 | Correct | Does not halt |
| Complement only | 5150 | Correct | Does not halt |
| Complement plus evolving register map | 5104 | Correct | Does not halt |
| Complement, map and shared constant base | 5081 | Correct | Does not halt |

The known incumbent rebuild reproduces its exact ELF bytes. [Build argv and hashes](../../artifacts/verify-growth/recovery-a/keccak/build-receipt.json.md), [final source](../../guests/src/keccak-f1600/main.rs.md), [generator](../../artifacts/verify-growth/recovery-a/keccak/gen-based-mapped-complement.py.md), [ELF](../../guests/keccak-f1600.elf.md), [candidate manifest](../../artifacts/verify-growth/recovery-a/keccak/candidate-manifest.json.md). Final ELF SHA256 is1bca5e6e9e82dde8980ec538787622972a6a6dc52285e8cca73661a66721d9c0; both canonical ELF paths match it. Final source SHA256 isd141f47e2033799dfecf9b34d58905b6fbb56f4afea9e25c30366f7c3865b305.

[Native mvm and normalize receipt](../../artifacts/verify-growth/recovery-a/keccak/frozen-native/receipt.json.md) binds both arms, eight seeds (zero,ff,seq,five fresh), full output, exactN/N-1/4096/0 scenarios and all argv/stdout/stderr. Both engines agree in80scenarios per engine, all full outputs equal the independent mandatory model, halt atN, and do not halt atN-1 or4096. Output comparison canaries reject shortened and last-byte-flipped data. [Earlier arm receipts](../../artifacts/verify-growth/recovery-a/keccak/first-native/receipt.json.md) retain the measured losers; this is not a search coverage certificate or optimality claim.

[Native CLI controls](../../artifacts/verify-growth/recovery-a/keccak/cli-controls/receipt.json.md) accept the candidate proof at diagnostic8192, independently confirm its full output, and reject wrong output, input, key, proof and requested4096. Candidate preprocessing key is155bytes. Proving at4096 rejects without producing a proof.8192 acceptance never satisfies the4096 gate. The verifier working directory contains no program, but no OS read-denial claim is made. The first controls script used a wrong JSON key; [exact error](../../artifacts/verify-growth/recovery-a/keccak/cli-check-initial-failure.log.md) and explicit resume of the same proof/logs are retained. [Proof transport](../../artifacts/verify-growth/recovery-a/keccak/transport/proof-index.json.md) reconstructs exact raw proof bytes from20gzip/base64 parts; the wrong-proof artifact is an exact one-byte XOR delta from it.

Both native workload interpreter suites pass2/2 tests each. The final offline locked release passes, selfcheck14PASS/0FAIL/0SKIP passes, and [FIPS/XKCP script](../../artifacts/verify-growth/recovery-a/keccak/fips.json.md) passes34cases. [Official QEMU receipt](../../artifacts/verify-growth/recovery-a/keccak/author-qemu/receipt.json.md) passes eight new full200-byte comparisons under the pinned rv64i engine and retains complete transcripts. This is author-run third-party-engine evidence; root must independently re-run it. Selfcheck's early-halting guest timing is excluded from true-execution growth claims. The root checkout's rvrun still returns success on a nonhalting prefix; the root owns integration of old3dd59d5. Counts here use explicit halt-aware native mvm/normalize helpers. No shared/CLI fix is smuggled into this branch.

## Independent root rerun

Fetch this worker's configured disco ref, review the diff, and cherry-pick only after independent checks. A fresh checkout can run from repo/:

```sh
env -u RUSTC_WRAPPER cargo build --release --offline --locked
python3 artifacts/verify-growth/recovery-a/keccak/gen-based-mapped-complement.py
python3 artifacts/verify-growth/recovery-a/keccak/build.py
python3 artifacts/verify-growth/recovery-a/keccak/measure.py root-independent incumbent based-mapped-complement
python3 artifacts/reference-rv64i/provision.py
python3 artifacts/verify-growth/recovery-a/keccak/reference-check.py root-independent-qemu
python3 scripts/reference-fips.py --out artifacts/verify-growth/recovery-a/keccak/root-independent-fips.json
env -u RUSTC_WRAPPER cargo test --release --offline --locked -p mvm --test workloads -p normalize --test interp_workloads
bash scripts/selfcheck.sh
```

Use unused stage names for each rerun. If necessary prepend the actual Rust toolchain's bin directory to PATH; this sandbox installed pinned1.90.0 into the inherited /opt/cache/cargo location, and its exact argv/version is retained. Expected native count5535/5081 with Keccak_budget_pass=False; expected QEMU8 full outputs and FIPS34passes. Canonical frozen reference fixtures are unchanged; the new reference driver directly exercises the actual manifest ELF through unchanged qemu_abi and mandatory model. Root's fresh seeds should be newly generated independently; remove only the new checkout's recovery fresh-seeds.json before measuring if needed, preserving this receipt packet.

## Registration, repairs and continuation

Field: cryptographic implementation/VM correctness. Expert moves: reproduce optimized incumbent, derive complemented Chi identities, check each round and tie runtime count to exact bytes. Raw sources: old generator/complement-search and native receipts, not broad baseline. Named methods: affine lane complement, evolving register map, native normalize/mvm, official QEMU and independent mandatory models. Outside pass: all outputs correct and halt<=4096; failure: mismatch, non-RV64I opcode or late/nonhalt. Hypothesis: complements plus allocation lower actual count; strongest rival: spills/conversions/Boolean overhead erase the gain. Observation: this implementation saves454; useful effect established here, independent root remeasurement remains required.

```text
Start from da8358f/e664b94; reproduce5535, emit a complemented/register Keccak route, measure native real counts atN/N-1/4096 with fresh seeds and independent full mandatory outputs. Keep all24 rounds, full200-byte ABI, plainRV64I, no host/precomputed-answer/ceiling bypass, preserve exact artifacts and hand root an independently rerunnable candidate. Keep all acceptance and security gates fixed.
```

Approach ledger: old heuristic complemented search only modeled gates61 versus known comparison58; it emitted no guest. Complement-only measured5150; mapped representation measured5104; shared constant base measured5081. Direct per-round complement-mask optimization and theta/rotation representation fusion remain untried. Known six-lane pattern is not claimed as new cryptography. [Repair log](../../artifacts/verify-growth/recovery-a/keccak/repair-log.json.md) retains generation, cwd/config and JSON-key errors with their repairs. Missing dotted Knowledge ids were recovered through actual -py/-json ids; report_blocked recorded the exact source failure and returned tool-working/missing-id. No general impossibility proof exists, so the ceiling/check/dispute remain unchanged.

Required protocol/120-bit end-to-end claims remain open and gate speed tuning. c3.rs/shared field/hash/transcript/PCS and Merkle are unchanged. This is the first measured recovery checkpoint, inside40iterations/60000tokens. Operator controls deadline; budget repair remains active and the worker remains available through root's independent checks.
