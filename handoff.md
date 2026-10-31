---
kind: evidence
---
# Magnetar Rust — 20261031f integration handoff

Current code base: main **9a945f651e3b2f2e1b1e78901c497ea10b9872e5**. This run preserves the rc125 lineage and later 22a Route A changes. The [inherited handoff](docs/handoff-before-20261031f.md) retains earlier measurements and architectural history; those observations are not new measurements in this run. Status: baseline development check passes; full scientific acceptance and paper performance remain open.

The three native Cargo CLIs preprocess a program into a 155-byte key, prove an RV64I execution, and verify using only key, public instance and proof. The Construction 3 engine implements Virtual Spartan over the binary/field SIMD relations, BinaryTwist registers/RAM/output tape/state, BinaryRouter shifts/sub-word stores, BinaryShout bytecode, and one MosaicPCS witness commitment with ring switching and a Ligerito evaluation argument. ROM/RAM0 commitments are made during preprocessing and have their own authenticated openings. The key binds the program and machine constraints; Fiat–Shamir uses SHA-256. There is no trusted setup, elliptic curve, lattice, algebraic hash or conjectured proximity-gap parameter in this engine.

The machine uses public read-only instruction memory and separate mutable byte-addressed data memory, deterministic public virtual-instruction expansion, aligned RV64I base operations and the commission's input/output ECALL ABI. Router instances include shifts and word variants, and byte/halfword/word stores. **A known contract mismatch remains:** the prover adaptively increases its execution budget and the C3 verifier does not enforce the requested cycle count. The zero-input keccak guest retires 7,038 instructions. This is disclosed in gaps.json and assigned to the binding audit; a successful local check does not settle it. See crates/mprove/src/{c3.rs,bin/magnetar-verify.rs} and the commissioned halt-within-N requirement.

## Security and claim gates

The shipped parameters remain S=149, rho=1/8. The unique-decoding query bound gives **123.681174785095 bits per partial level**; a union over at most ten partial levels gives **120.359246690208 bits**, before the much smaller field/hash terms in the landed GF(2^256) ledger. Packed values are GF(2^128). [SOUNDNESS.md](docs/SOUNDNESS.md) contains the reduction errors for Virtual Spartan, BinaryTwist one-hotness/address virtualization, Router, Shout, Mosaic batching, ring switching and PCS. Its historical GF(2^128) tables are retained history, not current challenge parameters. Each changed reduction must be re-derived against actual rounds/degrees before integration.

The declared ROM/QROM Merkle/Fiat–Shamir framing caveat remains explicit in gaps.json; this run has not supplied an outside cryptographer's verdict. Parameter arithmetic alone is not a proof of the complete noninteractive security claim. All 40 source claims, including 36 required claims, remain subject to independent Lab review. External execution evidence for a real EVM, official Spike/QEMU and another proving zkVM is being produced; none is inferred from our own interpreter or the earlier public-workload check. The [hash guest reference harness](scripts/reference-fips.py) passes 34 cases against a NIST SHA-256 vector, an XKCP Keccak vector and Python/OpenSSL hash results; [recorded observations](work/reference-fips/report.md) do not establish independent ISA or proof verification.

## Rebuild and present measurements

```sh
cargo build --release --offline --locked
GUEST_ELF="$PWD/guests/fibonacci.elf" bash scripts/selfcheck.sh
```

Dependencies are vendored and selected in [library-choices.md](docs/library-choices.md): RustCrypto sha2 for SHA-256 and Rayon for sparse sum-check parallelism, with licence/source/alternative measurements recorded there. Custom binary-field, additive-FFT/RS, transcript and protocol code is inherited pending renewed fitness review; this run has not established fresh library benchmark wins. Both x86_64 and aarch64 remain target platforms; only x86_64 has run here so far.

Root sandbox sandbox-7360dff594c6: Intel Core i7-8700 @ 3.20 GHz, 8 available logical CPUs, cpu.max=800000/100000, 16 GiB cgroup memory, Linux 6.8.0-101-generic, Rust 1.90.0 (1159e78c4). Rust was initially absent; it was installed locally. A stale RUSTC_WRAPPER=sccache pointed to an absent executable; clearing it allowed the offline release build. No source fix was needed.

**Fresh baseline observation:** offline locked release build passes. The existing CLI selfcheck passes **14/14, zero failures, zero skips** on fibonacci: preprocessing/key cap, honest proof, no-program-directory verification, parameter computation, 16 byte flips, wrong output, cross-key rejection and its small-guest flag comparison. That last comparison uses the same short actual trace and therefore does **not** establish 2^12-to-2^20 true-trace verifier growth. Full hidden check verdict: **unknown**. Fresh 2^20 per-stage CPU/wall/RSS/work/thread profile: **pending**. No speed or size improvement is claimed.

Historical anchors remain separate: 22a rc2 hidden verifier growth 11.51x; rc4 Route A was initially a measurement candidate. The older rc125/GTR handoff reports fibonacci 2^20 at 2,821s/10.20GiB/956,804B and 2^21 at 2,341s/13.98GiB/1,013,796B. Later main notes carry different Beelink rungs. These are different sources and machines, not comparable speedups. The old rc3 opt-level=3, 1.92x/doubling and roughly 1,000x gap diagnosis still needs its exact source/workload binding. Referee dispute **c309bb08b9af remains open**: 2^14 to 2^16 spans two doublings.

## Teams and next decisions

Three leads run concurrently: [prover rate](work/prover-rate/state.md), [proof size](work/proof-size/state.md), [verify growth](work/verify-growth/state.md). Each staffs at least three independent Runtime workers with its own sandbox, Codex gpt-6.1-sol/xhigh/subscription and byte-mounted canonical skills. Root also assigned three external-reference workers. Desired fleet is 16 boxes including root; current admitted/materialized counts are recorded with each candidate, never equated with that target. The GTR execution halt is respected.

[The dependency plan](review/plan.md) gates tuning behind required regimes, parameters, engine feasibility and correctness. Prover work first publishes the exact-release true-trace 2^20 stage table beside the paper model, then redesigns dominant stages. Size work binds the inherited 25b anatomy before claiming a reduction and publishes before/after byte accounting. Verify work compares exact source/input/hardware, separates cold process wall from warm compute, and preserves honest and rejection probes. The [approach ledger](approaches.md) records ownership and failed routes.

The passing incumbent is preserved. Every proposed change needs relevant scenario checks, the offline build and selfcheck on the integrated commit; the outside hidden gate and all required claims decide acceptance. The paper bar remains 7.2–8.7M cycles/s, about 599KiB and 11–13ms at 2^22 on its 12 M4 Max performance cores. Comparison hardware/outside-expert anchors remain provisional. Current run performance, proof-size and aarch64 results are unknown until measured.

