---
kind: evidence
---
# Keccak B: accepted native partial, target still open

current f1b9fcf 2^20 verify growth = UNKNOWN; Keccak 5135 > 4096 remains open.

Runtime accepted the submitted partial and returned `{"accepted":true,"retained":"this-result","stop":true}`. Research stopped at that instruction. This is a partial milestone, not a claim that the 4096 target or all required reference controls passed.

Start: f1b9fcf3122136e84f94ad21f80607b042316412. Runtime receipt commit: ec4cf30. Native partial/source commit: 21e2645. Branch/ref: refs/disco/magnetar-rust-sandbox-20261101b/sandbox-c9797b3e0ed7. No shared guests/build.py, guest release ELF/source, protocol, checks, parameters or manifest edits.

The experiment first reclaims sp as a lane and uses naturally aligned low writable addresses based on x0 for temporary storage. The next variant puts all25 lanes in integer registers, temporarily saves x17 during D composition, restores it, and uses the now-free parity home as the rotation temporary in rho/pi. Chi works on all-register rows. Pi remains a generation-time lane map; all24 rounds and all25 LE64 outputs remain.

Each row uses seed `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`. Each linked receipt contains that exact ELF SHA256, native retired count, complete native output, and separately computed full200byte output from the inherited independent Python model.

|Variant|Exact ELF SHA256|Native retired|Full outputs|
|---|---|---:|---|
|instrumented baseline rebuild|2d83a5bf3735a6901000513b6ada8c21e6876fd334472531878a9c0add338623|5135|[receipt](stage-baseline/first-native.json)|
|reclaim sp|943bc4fbdbf04f780208b4845bd9270f4a9aeb197f8a2cff357928d573ca168b|5017|[receipt](reclaim-sp/first-native.json)|
|all registers|2bf9de7bb7302c7f2e9dd21a32f9b35074bbe6e6e9bca1561a840f3c771e0af5|4946|[receipt](all-registers/first-native.json)|

All three halted with exact full output agreement on this one input. Best measured saving is189instructions;4946 still exceeds4096 by850. Generated per-round simulation also passes for each variant's fixed four-word generator seed. Neither observation establishes fresh/all-input correctness.

Native offline release build passed after unsetting the inherited `RUSTC_WRAPPER=sccache`; the first attempt failed because sccache was unavailable. Rust1.99.1 and the riscv64imac target were installed locally, with extensions disabled at guest compile. Inherited pinned Debian QEMU provision succeeded. Native helper is compiled unchanged from recovery-a/keccak/native-run.rs against the built mvm crate. Receipt source paths and exact compiler argv are in each build.json.

The first stage counter has an instrumentation bug: its state resets before expansion and writes `[]`. No stage count or floor claim is supported by those files. Fix this bookkeeping before using it for a source-count floor. Some descriptive generated comments still describe the inherited23-register layout; executable all-register generator is authoritative.

Pending: independent QEMU counting and full-output comparison, native fresh/boundary/all seed axes, FIPS202 control, N/N-1 and4096 halt controls, current candidate proof rejection/binding controls, scripts/selfcheck.sh, source floor by stage, and any next algorithmic route. The original inherited controls remain untouched. Do not promote this guest or report universal impossibility.

Next experiment: fix stage accounting, independently validate the all-register artifact, then attack theta/chi representation or algebraic scheduling using an explicit family-specific budget. The ordinary schedule's cost is not a universal lower bound.

Knowledge first check-in and best-source publication are queued (`knowledge_record#1`, `knowledge_record#3`); the required main page read is queued as `knowledge_read#2`. Do not issue duplicate requests while those receipts are pending. Local git holds all partials. Effective Runtime model/seat and total billed tokens/cost are unknown here; mounted requested profile is codex/openai/gpt-6.1-sol/xhigh/subscription.
