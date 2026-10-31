---
kind: evidence
title: PCS audit — construction gates, encoding cost and library fitness
---

This audit finds two blockers before performance promotion: the witness commitment is absorbed after the reductions it must bind, and query sampling aborts at advertised packed sizes n=35 and n=36. No production source, protocol interface, parameter, or performance implementation was changed. These findings concern frozen main 9a945f651e3b2f2e1b1e78901c497ea10b9872e5. They do not establish an accepted forgery or independent full soundness acceptance.

Worker branch: runs/magnetar-rust-sandbox-20261031f/sandbox-1edb9420cd73. First evidence checkpoint: e0700a13c7c5d7df071acda2ff031e15b538238c, pushed through the configured refs/disco refspec. This page and all published artifacts are evidence, pending independent rerun. Root alone owns integration and hidden acceptance. Dispute c309bb08b9af remains unresolved.

## Required construction audit

| Requirement | Actual construction and evidence | Assessment |
|---|---|---|
| Disjoint aligned Mosaic subcubes | mpcs/mosaic.rs:86 builds a deterministic decreasing-size registry; :158 checks pairwise overlap; block_start is suffix<<component_log_len. mprove/pcs.rs:43 derives layout from witness subcubes and auxiliary lengths. build_g_direct writes the packed table initialized to zero. | Source identities agree with §5.2; standalone end-to-end/determinism/tamper tests pass. This is not independent acceptance of every VM claim mapping. |
| One online commitment before all challenges | c3.rs:518 creates the transcript and :519 calls prove_vs. Memory reductions follow. Only :901 calls prove_pcs. pcs.rs:654 constructs cm_g and :658 first absorbs it. Verifier c3.rs:1075 calls verify_vs before :1319 verify_pcs, whose :789 absorbs cm_g. protocol3.rs:654 absorbs a_rom/log_t/input, not cm_G. | **Required mosaic-pcs regime fails source order.** Theorem 1's sequential reduction argument cannot be applied as stated. Keeping the honest witness fixed in the implementation does not constrain a dishonest prover. Source-order reproducer: [audit-source.py](artifacts/pcs/audit-source.py.md), [receipt](artifacts/pcs/source-audit.log.md). |
| Free lift and batching | lift_claim appends public Boolean suffix coordinates; one F256 alpha per claim; degree-2 sum-check over l rounds; round messages absorbed before challenges. verify_batch checks the running sum, terminal value and derived r_G. | Algebra and code structure agree locally. Batched claims must refer to a polynomial bound before the upstream reductions; the late-commit issue remains. |
| Ring switching | Commitment packs 128 bits/K. Protocol pairs adjacent K entries into F256, so l'=l-8, d=8, s has 256 F256 elements. check_ringswitch checks the s-vector equality, draws 256 F256 alphas, checks l' degree-2 rounds and terminal product, then applies the fixed selection identity to one K-table evaluation. | One shared implementation. Pair-fold identity avoids a second PCS call. Tests exercise the composition; a complete extraction proof of the deployed composition is still needed. |
| Ligerito evaluation | G uses tensor/subspace-monomial RS basis; ROM/RAM0 retain Lagrange basis. Each recursive F256 vector is split into two K columns. Roots precede queries; rows precede alpha/lambda or alpha/beta; all sum-check messages precede their challenge. Total rounds=mu0. | A Ligerito-family construction, with changes from the reference: first fold at the claimed evaluation point, an added lambda evaluation constraint, component split, and continued terminal sum-check instead of the reference's final revealed vector. A comment or passing honest test is not a theorem for these changes. |
| ROM/RAM0 binding | Preprocess constructs cm_ROM/cm_RAM0 without input. verify_bit_table_claims uses vk roots, derives table geometry, pads smaller logical points with high zero coordinates, batches, ring switches and verifies a separate Ligerito argument. | Two preprocessing commitments plus one online G commitment; **three evaluation arguments in the proof**, of which one handles all online witness components. ROM/RAM0 are not fresh online witness commitments. Their roots enter the transcript only at their opening stage. Bind the full public statement at genesis when repairing the ordering. |
| Hash and challenge fields | K is GF(2^128), modulus x^128+x^7+x^2+x+1, canonical little endian polynomial bits. F256 is K[tau]/(tau^2+tau+x^121). PCS alphas and round challenges use all 32 SHA-256 digest bytes. Query indices use challenge_u32. | Standard SHA-256 transcript, no replacement field/hash/PCS fork. Transcript state and counter framing are preserved. Full-system field-challenge coverage is root's broader ledger responsibility. |

Construction 3 step 1 and the discussion before Theorem 1 require the commitment before the reductions. Mounted source: inputs/sources/magnetar-2026-2423.txt, §5.2/§5.5, supplied by the commission; its SHA-256 is in [provenance](artifacts/pcs/provenance.json.md). A repair should prepare deterministic witness/auxiliary tables and cm_G first, absorb the full statement and cm_G, and then run the existing reductions/opening. This worker did not implement that protocol repair.

## Exact security arithmetic and its limits

The arithmetic below uses the commission's proven unique-decoding regime. With S=149 and rho=1/8, the per-level query term is (9/16)^149, giving **123.681174785095 bits**. Uniform sampling without replacement is no weaker than the independent-draw bound for a fixed bad set. Fully revealed levels add no proximity-query term; their hash binding still matters.

Actual accepted-key geometry: Vk::check_c3 permits a_rom<=30 and log_words_ram<=34. The current ROM width is **214+2*a_rom**, so at a_rom=30 it is 274, padded to 512, and the ROM packed index is n=32, not the ledger's older n=31. The schedule still has three partial levels. G's declared n<=36 schedule has four; RAM0 n<=33 has three. Thus the intended full accepted-parameter union remains L<=10. The preprocessor's RAM0_MAX_WORDS=2^25 is narrower than the verifier's admitted parameter envelope. Combinations producing G above n=36 hit an assertion rather than establish support.

| Partial levels L | Query union bits | Units of 2^-128 |
|---|---:|---:|
| 1 | 123.681174785095 | 19.957031173985 |
| 2 (current fib20 shape) | 122.681174785095 | 39.914062347969 |
| 3 | 122.096212284374 | 59.871093521954 |
| 9 | 120.511249783652 | 179.613280565862 |
| 10 | 120.359246690208 | 199.570311739846 |
| 12 | 120.096212284374 | 239.484374087815 |
| 13 | 119.980735066954 | 259.441405261800 |

S=149 is the smallest integer meeting the 10-level query union target. The verifier's derived union check accepts the 10-level corner and rejects a synthetic 14-level configuration. Exact rational comparisons and hashes are in [audit-source.py](artifacts/pcs/audit-source.py.md); actual library-derived schedules are in [audit.rs](artifacts/pcs/audit.rs.md) and [geometry.log](artifacts/pcs/geometry.log.md).

The inherited ledger's 200.9 units should be 199.57031174. Its repeated statement “3 levels = 120.70 bits” should be 122.09621228 bits under its own formula. Neither arithmetic correction settles total security. Rows 12–14's *declared* corner expression is (87+72+661)/2^256=820/2^256=2^-246.32051990. That expression is not a verified exact bound for every deployed reduction. The readable [Ligerito paper](https://angeris.github.io/papers/ligerito.pdf#page=14), equations (17)–(19), includes a matrix-vector projection field term and distinct protocol conditions that must be mapped to this variant. In particular, the code's fixed first selector coordinate and claim-point fold need a proof, not an appeal to random fresh coordinates.

The digest-equation arithmetic is 149*(102+69+69)=35,760, yielding 35,760/2^256=2^-240.87394088 **if** the asserted per-equation model applies. Counting verifier equations alone does not bound an adversary's oracle queries, Merkle collision/equivocation search, or Fiat–Shamir extraction loss. The source's declared ROM/QROM framing and its CR-only gap are therefore retained as caveats, not promoted into an independently proved QROM total. [Don–Fehr multi-round Fiat–Shamir research](https://arxiv.org/abs/2003.05207) treats oracle-query-dependent losses; no applicable reduction with its premises and constants has been checked here. Required security-bits/ligerito-evaluation remain conditional; outside-soundness-review remains unassessed.

Concrete operational failure: at n35 top mu29, the row domain is 2^32; at n36 top mu30, it is 2^33. evalarg::sample_queries casts these usize counts to u32=0 and Transcript::challenge_u32 asserts n>=1. Tiny malformed proofs reproduce aborts through the public verifier, while n34 returns false. Honest sampling calls the same routine. See [probe-envelope.py](artifacts/pcs/probe-envelope.py.md) and [native failure receipt](artifacts/pcs/envelope-probe.log.md). This disproves operational support for the full stated envelope, without claiming acceptance of a false statement. Do not silently narrow a check or declare the envelope fixed.

## Concrete 2^20 costs

The current shared layout for a_rom=6, log_t=20, output length 8 B, log_words_ram=7 gives l=33, 59 components, 7,281,311,808 populated component bits inside 8,589,934,592 logical G bits. PG has 2^26 K elements, **1 GiB**. This is geometry at T=2^20; the isolated native benchmark uses a deterministic pseudorandom table of that shape, not the actual packed guest witness. It does not duplicate the stage owner's full workload profile.

Actual guest/key binding was separately executed through the shared preprocessor, virtual expansion and run_guest_with_end: guests/scale/bin/fibonacci-scale.e20.elf, SHA-256 a69fac2dd6cc0b9afe9d6d70dce7931f7ccad2f6e97852b6286ba3b46ee0ce66, zero32-byte seed, 732,652 retired RV64I instructions, **1,048,576 padded micro-trace rows**, output8 zero bytes. The vk is155B, SHA-256 7663558fae98652a5c41412264fd4f4f5b9a157b2f073e2039c15738a27a5e0b, a_rom6/ROM width226/log_words_ram7. The resulting G is l33/n26. Rerun `artifacts/prover-rate/pcs/audit-bin --bind-guest guests/scale/bin/fibonacci-scale.e20.elf` after run-audit.sh; see [guest receipt](artifacts/pcs/guest-binding.log.md). Padded micro-trace rows and retired RV64I instructions are distinct denominators; no end-to-end proving-rate number is inferred.

| Item | Top G commitment | Recursive G commitment during opening |
|---|---:|---:|
| Schedule | (mu,nu)=(20,6) | (15,5), F256 split doubles physical columns |
| Physical columns | 64 | 64 |
| K message symbols/column | 1,048,576 | 32,768 |
| RS domain | D23, 8,388,608 rows | D18, 262,144 rows |
| Encoded K symbols | 536,870,912 | 16,777,216 |
| Logical codeword bytes | 8,589,934,592 | 268,435,456 |
| Leaves / internal nodes | 8,388,608 / 8,388,607 | 262,144 / 262,143 |
| Leaf SHA input bytes | 8,665,432,064 | 270,794,752 |
| Node SHA input bytes | 545,259,455 | 17,039,295 |
| SHA-256 compressions including padding | 159,383,550 | 4,980,734 |
| Butterfly pair slots | 5,368,709,120 | 125,829,120 |
| General K multiplication calls (rank-counted twiddles) | 5,301,600,320 | 123,732,032 |
| Queries / path bytes | 149 / 109,664 | 149 / 85,824 |

Hash input counts include leaf 0x00+u64be(index) and node 0x01+two digests, exclude SHA padding; compression counts include padding. No count is a measured memory-bandwidth byte count. Domain points use the shared deterministic additive tower; tensor polynomials span the same degree<2^mu RS space, so changing Lagrange to tensor changes the generator encoding, not the code distance. The audit's exact multiplication model counts the linear-map rank of public twiddle chains using shared field/tower functions; it is calibrated to the incumbent's small-count tests. It counts general multiplication *calls*, excluding cheap sks power-of-x tails, twiddle XORs, copies, and allocations.

Additional materializations: packed witness/aux tables and PG; per-leaf streaming midstate 44 B*2^23=352 MiB; complete digest tree (2*2^23-1)*32 B≈512 MiB. The measured top wave16 uses 2 GiB codeword buffers plus 2 GiB scratch, alongside PG and midstates. Top fold has 2^20 F256 entries (32 MiB); induced g has another 32 MiB and basis-row batches up to 128 MiB. At least 149*2^20 top tensor-row coefficients are processed by add_lagrange_terms. Mosaic batch delays bound-G component tables until round max(2,l-25)=8, capping their logical F256 payload at 1 GiB; ring switch streams two rounds then holds two 2^23-entry F256 factors (256 MiB each), plus sum-check scratch. These are representation counts, not a measured live-allocation sum.

The G evaluation-argument byte model for n26 is 502,624 B: 305,152 B opened row values, 195,488 B paths, 1,920 B round values, 32 B recursive root and 32 B terminal field. Mosaic batch/ring switch, ROM/RAM0 arguments, other reductions and wire framing are additional. This is not a reproduction of the inherited ~595 KB opening or a current whole-proof measurement.

stage | elapsed_s | cpu_s | rss_kib | work_units | threads | paper_model
--- | --- | --- | --- | --- | --- | ---
pcs_commit | 44.29 | UNKNOWN (rounded cpu/wall=4.11; approx182.03) | 5612272 process HWM, previous HWM1056936 | 536870912 encoded_symbols; 9210691519 SHA input bytes | requested8; actual encoder wave16x1, hash chunks up to8 | §5.2 packing + Ligerito encode and Merkle
pcs_open_rows_top | 6.57 | UNKNOWN (rounded cpu/wall=4.08; approx26.81) | UNKNOWN stage peak; cumulative HWM5612272 | 149 rows*64 K; 64 pruned tensor column evaluations; 149*23 siblings | open policy<=8, actual instantaneous peak unmeasured | Ligerito authenticated queries; streamed matrix re-evaluates targets
pcs_recursive_commit | UNKNOWN | UNKNOWN | UNKNOWN | 16777216 encoded_symbols; 287834047 SHA input bytes | UNKNOWN | Ligerito recursive split-table commitment
mosaic_batch | UNKNOWN | UNKNOWN | UNKNOWN | l=33 rounds; 59 components, 7281311808 source bits | env8; actual unknown | §5.2 lift exact, one degree-2 batched sum-check
ring_switch | UNKNOWN | UNKNOWN | UNKNOWN | d=8; 256 s-values/alphas; l'=25 rounds | env8; actual unknown | §5.2 ring switching
ligerito_reduction | UNKNOWN | UNKNOWN | UNKNOWN | 20 rounds; 149 queries/level, 2 levels | env8; actual unknown | Ligerito partial sum-check, tensor basis
isolated_process_total | 53.289400319 | 211.090298 | 5612272 | warm-table initialization + generate + top commit/open + authenticate | requested8; encoder16 | isolated native kernel process, not full prover

Native command: `python3 artifacts/prover-rate/pcs/measure.py target/release/commit-bench --leg --mu 20`. The wrapper sets MAGNETAR_THREADS=8/RAYON_NUM_THREADS=8/MAGNETAR_TIMING=1/MAGNETAR_RSS=1. The incumbent benchmark warms tables first. Deterministic seed is 0x8E4C0000 XOR 26; root 03c5501d7cc202ada4f235650cbd75ee37aa43a678ef92c46a6722d26119c4db; 149/149 paths authenticate. Binary SHA-256 6b1ea8c19f80e8bd93b370feb3735880e92cd88757741987cf3b657529d25c87. [Full receipt](artifacts/pcs/commit-n26.log.md).

Host: Intel Core i9-9900K, 8 online logical CPUs, affinity/cgroup details in provenance, cpu.max=800000/100000, memory.max=16 GiB. PCLMUL/AVX2 present, SHA-NI absent. Rust 1.91.1; release opt-level3/thin LTO/codegen-units4. This is one sample, not a paper median. No cross-machine speedup or normalized paper-rate comparison is claimed.

## Library fitness and actual comparisons

| Candidate | Source/version/license | Fitness and observed evidence |
|---|---|---|
| RustCrypto sha2 | vendored 0.11.1, hashes commit138dc5a05b93f8e49cda177fc6cfd7cc43673e5d; MIT OR Apache-2.0 | Already the shared SHA implementation. Same-byte workload rerun: 64B adapter best655.2ns/median866.5, direct best743.7/median936.0; 1MiB adapter195MiB/s vs direct171MiB/s. Digest equality holds. These noisy kernel observations compare two paths to the same library, not alternative PCS performance. [Receipt](artifacts/pcs/libbench-sha2.log.md). |
| RustCrypto polyval | vendored 0.7.3, universal-hashes commit prefix b69f449b165a (full local provenance is inherited); MIT OR Apache-2.0 | Reciprocal polynomial, not the deployed basis. Native harness: mfield12.456ns/mul best vs portable Polyval80.582; fixed-H UHF Polyval2.620ns/block is another operation. 1000/1000 same-u128 products differ. This is a negative compatibility control, **not** a same-field replacement win. [Receipt](artifacts/pcs/libbench-f128.log.md), [primary docs](https://docs.rs/polyval/0.7.3/polyval/). |
| Original Binius | IrreducibleOSS/binius@47675e19c86c0fb676f75437073a77af8e337938; Apache-2.0 | Archived 2025-09-09; source itself discourages security-critical use. No matched encoder/transcript benchmark. Historical archival status does not dispose of its successor. [Primary source](https://github.com/IrreducibleOSS/binius). |
| Binius64 field | binius-zk/binius64@fe81eee771f67cbb59d12a0d563280aab3031b83, 2026-10-30; MIT OR Apache-2.0 | **Current Ghash128b matches the deployed modulus and direct u128 polynomial-bit representation.** Candidate deserves conformance benchmarking; inherited blanket different-basis dismissal is stale. Packed SIMD multiply/square may fit behind shared mfield interfaces. Offline build attempted below: missing rand; bytemuck/derive_more/seq-macro also absent from vendor. Pinned upstream toolchain requests1.98.1, unvalidated here. F256 extension/tower domain/transcript compatibility and audit standing are unknown. [Primary source](https://github.com/binius-zk/binius64/blob/fe81eee771f67cbb59d12a0d563280aab3031b83/crates/field/src/fields/ghash.rs). No performance number or adoption claim. |
| Ligerito Julia/CryptoUtilities | bcc-research/Ligerito.jl@9a0d3a3b9d8217b3c07ba830884bc9e361fba1b5; experimental unaudited reference; no top-level license found | Reference uses non-systematic column encode and row Merkle tree, rate1/4, S148 and different recursion. Useful cost/model oracle; not a Rust/offline/transcript-compatible dependency. No code copied into production. [Primary source](https://github.com/bcc-research/Ligerito.jl). |

Library commands: `env -u RUSTC_WRAPPER cargo build --release --offline --locked --manifest-path benches/libbench/Cargo.toml`, followed by `benches/libbench/target/release/libbench sha2` and `... f128`, with both thread envs8. These use unchanged pre-existing harnesses. [Ligerito reference code](https://github.com/bcc-research/Ligerito.jl/blob/9a0d3a3b9d8217b3c07ba830884bc9e361fba1b5/src/ligero.jl) materializes m/rho*n entries, column encodes, then hashes rows. Its dimensions describe field-table size, not guest cycles. The current streaming implementation preserves those logical codeword/hash volumes and regenerates rows on opening. Its packing cost can therefore be compared structurally to paper §5.2 without pretending the Julia n20 config is a 2^20-cycle zkVM.

Exact blocked candidate command: `env -u RUSTC_WRAPPER cargo +1.91.1 check --release --offline --locked --manifest-path artifacts/prover-rate/pcs/upstream/binius64-fe81eee771f67cbb59d12a0d563280aab3031b83/Cargo.toml -p binius-field`. It fails: no matching package rand in the repo's vendored directory source. [Failure receipt](artifacts/pcs/binius64-offline.log.md). Archive URL/digest in binius64-archive.json identifies source bytes; fetched source is local-only and not integrated. Next useful audit: vendor a minimal detached field-only dependency closure, verify multiplication/square/inverse and packed operations against existing mfield on identical u128s, then time the identical butterfly workload through one adapter. Do not substitute the whole Binius proof system.

## Ranked experiments for the stage owner

1. **Correct the construction and query envelope first.** Root must assign prechallenge commitment/full-statement binding and a wide-domain query API or a faithfully justified envelope guard. Re-run honest, forged-entry, cross-key/output/byte tamper, and full outside checks. A passing scalar-query test cannot repair transcript soundness.
2. **Revisit full one-hot fetch representation.** At fixed T20/output8, shared geometry a_rom6 gives PG1GiB; a_rom15 gives PG8GiB and a logical64GiB codeword. The sparse OHF support still occupies a dense committed subcube of 2^(log_t+a_rom) bits. Audit chunked one-hot decomposition under the existing BinaryShout theorem: a15 split into three five-bit chunks would replace 32768*T fetch bits by 96*T before padding. This is the paper's known shared-address representation (§4.4), not a new construction. Its adaptation to this engine is a potential structural reduction, not a verified protocol or measured win. Require one-hotness and lookup-binding proof before prototype promotion.
3. **Remove unused tensor-path scratch without changing math.** Streaming allocate tuple is gather n + interp n + interp-scratch2n + eval-scratch4n per column. Tensor rs_extend_rate_into_par immediately takes the butterfly and ignores the last seven n. At mu20/wave16 those unused arrays account for **1.75GiB**. Materialized path similarly allocates transform scratch its tensor branch does not use. Measure committed bytes/root equality and process RSS at the same geometry, then the full stage. No change implemented.
4. **Treat wave scheduling as an observed variable.** Selection can choose wave>requested CPUs because inner=max(t/wave,1). The native8-thread request chose16x1. A controlled same-source experiment should pin wave budget/thread cap and sample actual threads/CPU/RSS. Improvement is unknown; oversubscription alone does not prove slowdown.
5. **Avoid materializing repeated tensor rows where algebra permits.** add_lagrange_terms still builds 149 complete coefficient rows and accumulates them into g. Evaluate a factored/tiled sum-check consumer inside the same PCS, keeping transcript and row identities identical. The verifier already exploits tensor form; prover savings need a full correctness and time comparison.
6. **Benchmark Binius64's matching GHASH backend.** Source makes it a credible library candidate. Offline dependency closure, toolchain, license, conformance and native timing remain gates; no library switch is proposed as settled.

The paper gives no exact committed-bit census for this arithmetization. The counts above identify amplification and unneeded storage, but cannot by themselves attribute the whole reported throughput gap to one stage. Stage owner's exact executed trace profile remains decisive. No tuning is promoted while required gaps are open.

## Validation, provenance and handoff

The pinned release build passed after unsetting inherited RUSTC_WRAPPER=sccache, whose executable is absent. Initial exact command failed cargo-not-found; toolchain was installed into the environment cache. bash scripts/selfcheck.sh then passed14/14, including jail verify,17 byte flips, wrong output and wrong key. Its 2^20 request used a short halting guest and returned equal-size proofs; it is **not** a true-trace scaling measurement. Standalone mpcs mosaic_pcs_e2e passed3/3, including tampered component rejection. The incumbent tensor multiplication model test passed1/1. The audit harness additionally checks source order, exact arithmetic, schedules, rejected14-level union and the wide-query aborts. [Selfcheck](artifacts/pcs/selfcheck.log.md), [PCS tests](artifacts/pcs/pcs-e2e.log.md).

Recheck from repo root:

```bash
env -u RUSTC_WRAPPER cargo build --release --offline --locked
env -u RUSTC_WRAPPER MAGNETAR_THREADS=8 RAYON_NUM_THREADS=8 bash scripts/selfcheck.sh
bash artifacts/prover-rate/pcs/run-audit.sh
python3 artifacts/prover-rate/pcs/audit-source.py
python3 artifacts/prover-rate/pcs/probe-envelope.py
```

The last command should print ENVELOPE_REPRODUCED n34_returns_false n35_n36_abort_u32_domain. This is a failure reproduction, not a successful verifier claim. No CHECK.md line was changed; no dispute was manufactured to bypass these repairable implementation issues.

Mounted commission/previous/claims/full original source packet/Codex profile and all three canonical skills were copied under artifacts/prover-rate/pcs/{inputs,skills}; provenance lists their hashes. No descendants were started; the supplied Codex/openai/gpt-6.1-sol/xhigh subscription profile is retained unchanged. Approaches ledger and root dependency plan were read before this owned path was used. Partial evidence was published within10minutes and updated as findings arrived. Git author identity was missing; local repo identity Runtime PCS audit worker was configured before the checkpoint push.

Unknowns: independently accepted extraction/security theorem; full QROM losses; accepted forgery; full executed2^20 PCS-stage CPU/RSS; current whole-proof codec bytes; Binius64 matching-workload performance and independent audit; hidden acceptance; paper-reference host comparison. These are not inferred from prior public checks, comments, or cross-machine timing.
