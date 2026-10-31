# Magnetar Rust — 20261031b pilot

This Rust workspace preprocesses RV64I ELFs, generates Construction 3 proofs, and verifies them using a 155-byte program key. The current run is **not SOLVED**. A source audit found that the inherited soundness ledger prices several memory reductions over GF(2^256), while those reductions actually use GF(2^128). Their full composed 120-bit guarantee must be repaired or rederived before performance redesigns can be accepted. Required external-executor comparisons also remain open.

The inherited source is `9a945f651e3b2f2e1b1e78901c497ea10b9872e5` (main's checked record). The current integration branch is `runs/magnetar-rust-sandbox-20261031b`. The first code change, `b55450e`, repairs the development growth ruler; it changes no cryptographic engine or proof bytes. Runtime research and recovery state lives in Knowledge under `pages/magnetar-rust-sandbox/`. Prior notes are preserved in [the inherited handoff](docs/handoff-inherited-20261022a.md); its historical and contradictory statements do not override this account.

## Build and run

```sh
cargo build --release --offline --locked
cargo run --release --offline --locked --bin magnetar-preprocess -- --program guests/fibonacci.elf --vk vk.bin
# input.bin contains exactly 32 bytes.
target/release/magnetar-prove --program guests/fibonacci.elf --input input.bin --cycles 4096 --proof proof.bin --public public.json
target/release/magnetar-verify --vk vk.bin --cycles 4096 --proof proof.bin --public public.json
bash scripts/selfcheck.sh
python3 scripts/selfcheck-scaling-calibration.py
```

The release build uses opt-level3, thin LTO, four codegen units and panic=abort. Dependencies are vendored and `.cargo/config.toml` replaces crates.io. A fresh offline locked release build on the root sandbox succeeded with rustc/cargo1.99.1 in33.24s. This compiler differs from several historical receipts (1.91.1); no cross-compiler speedup is claimed. The sandbox's default PATH omitted the installed tools; `export PATH=/nix/profile/bin:$PATH` resolves them. Tool availability is separate from the offline deliverable.

## Architecture and proved statement

`mvm` loads and executes ELF64 RV64I under a Harvard architecture. Executable PT_LOAD segments are public immutable instruction memory; data memory is separate, byte addressed and initially zero except loaded data. Registers start at zero except sp=0xfffff000. Fetch is four-byte aligned; loads/stores are naturally aligned; unsupported ISA extensions and instruction-memory stores fault. ECALL1 returns input length,2 reads up to eight input bytes,3 appends one to eight output bytes, and93 exits with a0=0. FENCE is a no-op. The virtual ISA expands source instructions deterministically from the program; it covers immediate/register shifts and word variants, arithmetic/control flow, loads and subword stores. BinaryRouter has four shift classes including SRLW and a separate subword-store instance. See [virtual ISA](docs/VIRTUAL-ISA.md) and [workload ABI](docs/WORKLOADS.md).

`marith` defines the dual SIMD binary and extension-field R1CS relations sharing a witness. `mspartan`/`protocol3` perform BinarySpartan/Virtual Spartan reductions. `memwire`, `memstages` and `memwire_stages` connect BinaryTwist registers/RAM/tape, one-hotness refinements, state, BinaryRouter and BinaryShout bytecode lookups. `mpcs` batches the committed and virtual claims through MosaicPCS, ring switching and Ligerito. `mfield` and `mhash` are the shared field and standard-hash primitives. The sparse sumcheck engine and its dense reference remain separate instruments for checking the same relation.

One cm_G commitment covers the disjoint-subcube packed witness and one Ligerito evaluation argument discharges its batched evaluation. The key also contains cm_ROM/cm_RAM0 preprocessing commitments, whose evaluation openings are additional proof components; saying there is only one opening in the entire serialized proof would be inaccurate. The verifier receives only vk, public instance and proof. Program identity, public input, output, trace header and component claims enter the transcript/binding machinery. Honest and rejection probes support behavior, not a complete knowledge-soundness theorem.

**Cycle-budget discrepancy remains under audit.** Current C3 chooses T from the actual halting trace and truncates earlier padding. Its verifier ignores the positive --cycles flag as a bound; the historical notes call this floor/trace-driven semantics. The commission says execution must halt within N. Two delivered cryptographic guests exceed4096 instructions. No new ruling resolving this interface discrepancy has been received; the flag-only growth test cannot settle succinctness. The strict development ruler uses different calibrated long-running scale ELFs and checks actual header T and retired-count buckets.

## Soundness and Fiat-Shamir

The actual PCS constants are S=149 and rho=1/8. Under the commissioned unique-decoding regime, a partial level contributes (9/16)^149. Exact rational threshold comparisons and logarithms give:

| Partial levels | RS-only bits |
|---:|---:|
|1|123.681174785095|
|3|122.096212284374|
|9|120.511249783653|
|10|120.359246690208|

The inherited three-level120.70 and some rounded union units are arithmetic errors. Ten levels consume199.57031174 units of2^-128, leaving56.42968826 units before the2^-120 threshold. This arithmetic establishes the proximity-query term alone.

| Reduction | Actual inspected field / current status |
|---|---|
|BinarySpartan/Virtual Spartan|F256 machinery exists; complete current round/degree accounting under audit|
|BinaryTwist registers/RAM and one-hotness|`memwire::K=u128`, multiplication via mmem's F128 engine; challenges use `challenge_field`, not full256-bit draws|
|State, BinaryRouter and related memory drivers|Import/use the same128-bit helpers; inherited256-bit ledger prices are unsupported|
|BinaryShout/tape and all batching links|Actual wiring and sum of error terms being independently traced|
|Mosaic batching, ring switching, Ligerito evaluation|F256 challenges confirmed in PCS source; all three openings' errors must be counted|
|RS proximity|149 queries, rate1/8, exact table above; full revelation contributes no proximity term|
|Merkle binding and Fiat-Shamir transformation|Quantitative adaptive binding/extraction and noninteractive/QROM loss remain UNKNOWN|

A32-byte zero-extended field encoding does not turn a128-bit challenge into a256-bit challenge. `security_bits=120` is the inherited target/declaration, explicitly under audit in magnetar.json; it is not a fresh established full-proof guarantee. Raising the query count alone cannot repair a missing bound in a different reduction. Required gaps are named in gaps.json, and dependent optimizations are held until they close. The source ledger is [SOUNDNESS.md](docs/SOUNDNESS.md), whose dated historical derivations must be read with these corrections.

Fiat-Shamir and commitments use SHA-256, with domain-separated transcript absorbs and challenges. The code contains no proving-path elliptic curves, lattices, trusted setup, algebraic hash, or conjectured RS proximity gap. Keccak-f[1600] serves a guest workload and a hash API, not the current transcript. Standard-hash use is distinct from proving the complete noninteractive reduction's quantitative security.

An additional PCS-envelope issue is being reproduced: `sample_queries` casts its usize domain to u32; supported n35/36 schedules can require2^32/2^33 rows and truncate that bound. A wider unbiased sampler is the assigned repair; the supported regime will not be silently narrowed.

## Measured evidence

All new rows below use source9a945f6 and root release binaries built with rustc1.99.1, Linux x86_64, container04c1fe9ff725. Root limits:16GiB memory, cpu.max800000/100000 (eight CPU equivalents), cpuset0-11. CPU model/topology and interference receipts for the complete profile are pending; no reserved-core or normalization claim is made. Native files are retained in root `review/` and are being exported to Knowledge.

| Workload / actual scale | Prove time | Proof bytes | Verify samples(ms) | vk |
|---|---:|---:|---|---:|
|fibonacci-scale, T2^12, retired3141|13.8599s|543724|91.5505,79.8616,75.0372|155B|
|fibonacci-scale, T2^14, retired11727|46.1744s|681316|173.9917,85.8128,109.5335|155B|
|fibonacci-scale, T2^20|UNKNOWN: prove running|UNKNOWN|UNKNOWN|UNKNOWN|
|fibonacci-scale, T2^22|UNKNOWN: not yet run in this run|UNKNOWN|UNKNOWN|UNKNOWN|

The fresh2^12/2^14 proofs accepted. Their size ratio is1.25306, below2x. Verification timing uses one warmup plus three fresh CLI processes per point on the same root sandbox, and is not a throughput comparison against another host. The original development selfcheck passed14/14, including16 byte flips, changed-output rejection, cross-key rejection and a no-program working-directory verification. It was a partial ruler: its growth test only changed flags on a short guest, accepted proof growth below4x, and could skip a failed2^20 proof. The replacement enforces actual trace buckets, <=2x proof growth and <=8x verify growth and refuses incomplete work. Its arithmetic calibration accepted the inclusive boundaries and rejected14 degraded receipts, including NaN, missing quantities, omitted2^20, wrong trace buckets and rejected honest verification. The full strict verdict is pending2^20; no skip is a pass.

Paper comparison for every release:

| Scale | New rate / bytes / verify / RSS | Applicable paper bar |
|---|---|---|
|2^20|UNKNOWN, complete native profile pending|source workload/row and measurement scope being bound; no invented stage times|
|2^22|UNKNOWN, no new run|Table3:7.2–8.7M cycles/s by workload; Table2:~599KiB,11–13ms,~6GiB; Table8 optimized rows9.5–12.8M cycles/s|

The paper used12 M4 Max performance cores and128GiB, median of three after a warmup; its proving time excludes execution/trace construction, which it reports separately. These sandbox numbers cannot be normalized into M4 results. The bound long-running workload must also be distinguished from the commission's small seeded workload. Historical rc12 evidence in gaps.json reports a green2^22 fibonacci row at1113.3s/13.925GiB/1025124B/50ms; this is inherited evidence on its named historical gate, not a new measurement here. The ~1000x diagnosis is not yet validated on a bound same-host workload. The archived1.216s@2^14 to4.482s@2^16 gives1.91984x per doubling, but is historical and does not close referee disputec309bb08b9af.

The inherited proof anatomy is now located: benches/verify-scale/e20/proof.bin has958808B and a595112B Mosaic section; a different historical diet6 artifact has956804B and the same section size. The former fails against the current key geometry (cols_rom190 versus226). These files are useful historical anatomy, not current-valid proofs or savings baselines. Source/ELF/seed/binary provenance remains to be fully bound before any before/after claim.

## Guests and independent references

All fifteen ELFs and Rust/C guest sources are in guests/. Public JSON encodes exact lowercase input/output hex. Seed words a,b,c,d are little endian; u64 arithmetic wraps. Functions follow the commission: Fibonacci and hot-cell loops use16+(a&31); stream-copy emits four copied words; pointer-chase uses the four-entry seed table; binary-search emits unsigned lower_bound(d) in sorted[a,b,c]; radix-sort emits four sorted words; LZ4 decodes the specified overlapping block to32 bytes; varints roundtrip four masked56-bit values. SHA-256 emits the standard seed digest; Keccak applies the raw24-round permutation and emits25 lanes; Merkle hashes the specified two-level seeded path. Token workloads use256-bit balances, checked transfer/allowance logic and the eight-transfer mixed block. The EVM workload interprets the exact fixed bytecode with modular EVM addition and revert semantics.

Internal independent interpreters and workload models are present. Required actual QEMU/Spike, real revm/geth, FIPS-vector and second-zkVM comparison receipts have not been located or completed, so those four required reference claims are open. The independent-reference worker owns their closure. QEMU10.2.4 is available; its Linux-user syscall ABI requires a faithful adapter for the guest ECALL interface. No internal Python model will be relabelled as a real EVM or second zkVM.

## Libraries, platforms and remaining work

Vendored release dependencies include RustCrypto sha2/digest and their support crates, rayon/rayon-core/crossbeam/either and libc under their compatible licences. The inherited adoption measurements and provenance are in [library choices](docs/library-choices.md). sha2 was adopted after a measured1.43–1.53x gain; rayon was adopted for fine-grained sparse sumchecks. Historical alternatives included polyval/ghash (different representation/fixed-H interface), binius (basis and availability mismatch), keccak, generic Merkle crates, criterion and merlin. Those historical observations are not a new ecosystem audit. Custom binary-field, RS, MLE and protocol-specific Merkle code remains, with further comparisons gated behind soundness and stage profiling. No new library adoption is claimed here.

x86_64 accelerated and portable field paths are inherited. aarch64 PMULL code and cross-check scripts exist; on-silicon aarch64 validation is UNKNOWN. Reference-machine and outside-cryptographer anchors remain unselected and do not authorize normalized claims or unsolicited external messages.

Three gap leads each started at least three independent Runtime workers using Codexgpt-6.1-sol/xhigh subscription profiles and canonical skills in distinct sandboxes. Runtime later aborted the proof-size and verify-growth descendants when their manager drivers completed; their parent executors then had no inbox. Root is recovering those six paths directly from saved pages/refs while the prover team remains live. Intended13 boxes is not an actual live-box count. The exact owned-tree snapshots, known sandbox identities, lifecycle failures and admission receipts are in Knowledge review/staffing-20261031b; each release records the current snapshot and unknowns. The first referee admission timed out300s and was absent from the observed owned tree; it is not counted as a live referee.

Next dependency order: repair/rederive actual field and noninteractive security; finish independent execution references and cycle-statement audit; complete exact-release2^20 stage wall/CPU/RSS/work profile; then redesign the dominant stages and publish exact byte accounts and independently remeasured gains. Keep the correctness gate unchanged and preserve passing code. The current run has no new SOLVED verdict.
