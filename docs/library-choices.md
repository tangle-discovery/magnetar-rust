# Library choices (2026-10-20 library-adoption program)

Directive (2026-10-19): for every primitive where a mature, audited,
licence-compatible crate exists, reuse it **vendored** so the offline build
works; our code stays only where it beats the library we **measured** it
against. Pre-registered rule (handoff §10): adopt only on **≥1.3× measured
wins or audit-value parity**; proofs must stay byte-identical; the
fresh-CARGO_HOME `cargo build --release --offline --locked` must stay green.

Execution notes (honest constraints found while running the program):

- **static.crates.io is egress-blocked in this sandbox** (curl: HTTP 403
  `AccessDenied` S3 XML for every `.crate` path; `crates.io` API likewise
  403 via curl). github.com, codeload.github.com, api.github.com,
  raw.githubusercontent.com and **index.crates.io are reachable**, and the
  `webfetch` tool reaches the crates.io API. So: **no crates.io tarballs**
  were downloaded; instead every vendored crate is the exact **GitHub source
  tree at the commit crates.io published** (for trustpub-published releases
  that commit is recorded on crates.io itself; verified for keccak 0.2.2 =
  `ae48039…`, the same commit as the `keccak-v0.2.2` tag). Cargo consumes
  them through a classic directory-source vendor tree (`.cargo/config.toml`
  replaces crates-io), each entry carrying an unverified
  `.cargo-checksum.json` (`package: null`), and the workspace lockfile pins
  them without registry checksums. Provenance table below.
- Vendored manifests were **normalized** so they parse standalone:
  `[lints] workspace = true` references dropped (upstream CI lints only),
  rayon/rayon-core `*.workspace = true` package metadata inlined from the
  rayon workspace root, `wasm_sync` inlined as optional. No source (`src/`)
  file was modified. Two crossbeam monorepo root files (`no_atomic.rs`,
  `build-common.rs`) are included where `build.rs` requires them.
- The release workspace still builds **offline, --locked, from a fresh
  CARGO_HOME** (verified with fresh CARGO_HOME *and* fresh target dir,
  1m40s) and `cargo test` is 442/442 green. Proofs for fibonacci,
  evm-erc20-transfer and keccak-f1600 (2^12, zero-seed) are **byte-identical**
  pre/post adoption (sha256 recorded in the run log; `cmp` clean, all verify
  OK).
- Measurement harness: `benches/libbench` (dev-only, **detached** workspace —
  never enters `cargo build --release` of the release workspace; builds
  offline against the same vendor tree). best-of-5 / median-of-5 wall time,
  `black_box`, 2 warmups. Host: AMD Ryzen AI MAX+ 395 (zen 5, sha_ni +
  pclmulqdq + avx2 + avx512 present), 32 hardware threads
  (`available_parallelism()` = 16), rustc 1.91.1, release profile of the
  workspace (opt-level 3, thin LTO, codegen-units 4).

## Decision table

| Primitive (ours) | Candidates examined | Licence(s) | Audit status (RustSec DB 2026-10-20) | Measured (this host) | Decision |
|---|---|---|---|---|---|
| **SHA-256** (mhash, was hand-rolled portable + SHA-NI) | `sha2` 0.11.1 (RustCrypto) | MIT OR Apache-2.0 | RUSTSEC-2021-0100 (AVX2 miscompute) patched ≥0.9.8 → 0.11.1 unaffected; prompt upstream fix history | 64B one-shot: ours 102–106 ns vs crate 61–69 ns (**crate 1.53×**); 1MiB: ours 1464 vs crate 2089–2207 MiB/s (**crate 1.43×**). Cross-check digests equal; post-adoption adapter ≈ direct (67.9 vs 63.3 ns, +7% wrapper) | **ADOPT** (≥1.3× both shapes). mhash::sha2 public API unchanged, internally delegates; FIPS 180-4 ⇒ proofs byte-identical |
| **Keccak-f[1600]/SHAKE256** (mhash, hand-rolled) | `keccak` 0.2.2 (RustCrypto sponges) | Apache-2.0 OR MIT | RUSTSEC-2026-0012 (opt-in ARMv8 `asm` feature unsound) patched ≥0.1.6 → 0.2.2 unaffected | permutation: ours 282–317 ns vs crate 226–250 ns (**crate 1.27× best**); 4MiB absorb at rate 136: ours 416–442 vs crate 524–539 MiB/s (**crate 1.22–1.26×**) | **KEEP OURS** (under the 1.3× bar; audit parity alone does not justify vendor surface since **Keccak is not on the host hot path** — the transcript/audit chains are SHA-256; keccak_f1600/Shake256 serve the mhash public API and examples. Revisit if a Keccak transcript lands). Permutations cross-checked equal |
| **F128 = GF(2^128) mul, packing basis x^128+x^7+x^2+x+1** (mfield, PCLMUL 4×64 schoolbook + fold; aarch64: same decomposition on FEAT_PMULL `vmull_p64`/`vmull_high_p64` since 2026-10-21, runtime-detected, portable fallback) | `polyval` 0.7.3 (RustCrypto), `ghash` 0.6.0, `gf128` | polyval/ghash: Apache-2.0 OR MIT; **`gf128`: no such crate on crates.io** (API 404 + sparse-index 404, checked 2026-10-20) | polyval deps clean at pinned versions (cmov RUSTSEC-2026-0003 patched ≥0.4.4; pinned cmov 0.5.3 unaffected) | variable×variable mul (sumcheck hot shape): ours 9.9–10.3 ns vs polyval portable `Mul` 21.8–22.2 ns (**ours 2.2× faster** — polyval's PCLMUL path exists only for fixed-H UHF streams: 2.13 vs our 10.5 ns/block, a primitive we do not run). Basis check: 1000/1000 random pairs differ — polyval encodes the **reciprocal polynomial** x^128+x^127+x^126+x^121+1 (RFC 8452), so it is not bit-compatible with our packing basis | **KEEP OURS** (we beat the comparable library path 2.2×; the winning library path is a different primitive and a different encoding, not drop-in) |
| **F256 = K[y]/(y²+y+μ)** (mfield tower256, Artin–Schreier over the GCM field) | `binius-field` 0.1.0, binius GitHub | binius crates.io entries: **empty reserved placeholders** (“Reserved by the Binius project”, 3 LOC, no lib); GitHub IrreducibleOSS/binius is **archived**, Apache-2.0 | no audited release exists; upstream defunct/archived | ours 27.2–30.5 ns/mul (recorded; informational). No fair library datapoint: binius tower GF(2^256) is a **different field representation** over GF(2), not our K-tower — a swap changes every proof bit | **KEEP OURS** (no drop-in candidate; representation mismatch breaks byte-identity) |
| **Merkle tree, SHA-256, domain-separated** (mhash) | `merkle_light` (2019-era, unmaintained), no maintained audited generic Merkle crate found on the index | n/a | no candidate with audit standing | ours: 6752 kleaf/s (2^16 leaves), root+open+verify covered by tests | **KEEP OURS** (no candidate meeting the bar; framing is protocol-specific) |
| **Additive FFT / RS encode (g-split descent, mpcs::rs)** | binius family (only serious library candidate) | Apache-2.0 (archived) | as above: placeholder crates, archived repo | not measurable drop-in: algorithms are basis/domain-specific (our tower + packing basis); swapping changes proof bytes | **KEEP OURS** |
| **Parallelism (fixed-boundary chunked `std::thread`, msumcheck::parallel)** | `rayon` 1.12.0 (+rayon-core 1.13, crossbeam-deque/epoch/utils, either) | MIT OR Apache-2.0 | crossbeam RUSTSEC-2021-0093 / 2022-0041 / 2026-0204 all patched at pinned versions | chunked F128-heavy fill, 16 threads: rayon **2.7–2.8× at n=2^12** (spawn-per-call overhead is ours), **parity at n=2^16–2^22** (ratios 0.70×–1.45× across runs — within run-to-run noise) | **KEEP OURS now** (per brief: migration is a later change). Recording: the small-dispatch gap is our per-call `thread::scope` spawning; a persistent worker pool is a std-only future fix that would capture most of rayon's win without a dependency |
| **Bench harness** | `criterion` 0.8.2 | MIT OR Apache-2.0 | clean | n/a (it is tooling, not a primitive) | **REJECT** as a dependency: pulls a ~30-crate tree (plotters, regex, …) into vendor for zero release-path value; `benches/libbench` script-style harness suffices and is committed |
| **Transcript** (SHA-256 chain, dom-separated) | `merlin` | MIT | audited (Bulletproofs lineage) | not measured: merlin's protocol format is incompatible with our core-contracts transcript — adoption rewrites every transcript ⇒ proofs change | **KEEP OURS** (byte-identity rule) |

## Provenance (vendored sources; repo@commit → vendor/ entry)

Release-path entries (consumed by the workspace build):

| crate | version | source commit | licence |
|---|---|---|---|
| sha2 | 0.11.1 | RustCrypto/hashes @ 138dc5a05b93f8e49cda177fc6cfd7cc43673e5d (`sha2-v0.11.1`) | MIT OR Apache-2.0 |
| digest | 0.11.3 | RustCrypto/traits @ 2fb9ed8922e244117040bb037a7d141a6a2b8228 (`digest-v0.11.3`) | MIT OR Apache-2.0 |
| crypto-common | 0.2.1 | same traits checkout (`crypto-common` 0.2.1 satisfies `0.2`) | MIT OR Apache-2.0 |
| block-buffer | 0.12.0 | RustCrypto/utils @ bff92a8c33629ae8e9d1407f3b7fea604992dd0f | MIT OR Apache-2.0 |
| hybrid-array | 0.4.15 | RustCrypto/hybrid-array @ 09310c55b75e2cd408951c7e2e86dba16c63fc68 (`v0.4.15`) | MIT OR Apache-2.0 |
| typenum | 1.20.1 | paholg/typenum @ v1.20.1 | MIT OR Apache-2.0 |
| cfg-if | 1.0.5 | rust-lang/cfg-if @ 8b0a2b0fc1fa3b3741b9e72895f390cf499fe36f (`v1.0.5`) | MIT OR Apache-2.0 |
| cpufeatures | 0.3.0 | RustCrypto/utils @ bff92a8c33629ae8e9d1407f3b7fea604992dd0f | MIT OR Apache-2.0 |
| libc | 0.2.191 | rust-lang/libc @ 0.2.191 | MIT OR Apache-2.0 |

Eval-only entries (present so `benches/libbench` builds offline; **not**
referenced by the release workspace's Cargo.lock): keccak 0.2.2
(RustCrypto/sponges @ ae480398120a0e753048dcf03dfeb2f6882c15aa, trustpub
SHA), polyval 0.7.3 (RustCrypto/universal-hashes @ b69f449b165a…),
universal-hash 0.6.1 (RustCrypto/traits @ 82279a5a9ff2…), cpubits 0.1.1 /
ctutils 0.4.2 / cmov 0.5.3 (RustCrypto/utils @ bff92a8c…), subtle 2.6.1
(dalek-cryptography/subtle @ 5457b5448b02…, **BSD-3-Clause** — permissive and
compatible), rayon 1.12.0 + rayon-core 1.13.0 (rayon-rs/rayon @
594e41a0c22d…), crossbeam-deque 0.8.8 / crossbeam-epoch 0.9.21 /
crossbeam-utils 0.8.23 (crossbeam-rs/crossbeam @ 2920c9842902…), either
1.19.0 (rayon-rs/either @ v1.19.0).

## Ruler evidence

- `cargo build --release --offline --locked` green from **fresh CARGO_HOME
  and fresh target dir** (post-adoption).
- `cargo test --release --offline --locked`: **442 passed / 0 failed** (443
  before; the removed test cross-checked our deleted SHA-NI internals whose
  subject moved upstream with the crate).
- Proofs byte-identical pre/post adoption for fibonacci, evm-erc20-transfer,
  keccak-f1600 (2^12 cycles, 32-byte zero seed): sha256 of proofs
  `2d6a6954…`, `74e4ab12…`, `864822f8…` before and after; `cmp` clean; all
  verify OK.
- `cargo vendor` could not run (static.crates.io blocked) — the vendor tree
  is assembled by script from the pinned commits above
  (`benches/libbench` documents reproduction; assembly script kept in the
  session workspace, the vendor tree itself is committed).

## Follow-ups recorded (not in this task's scope)

1. rayon migration: only worth it if small-dispatch parallel calls become
   hot; a std-only persistent worker pool is the cheaper equivalent.
2. Host-side Keccak: if the transcript ever moves to Keccak, re-run the row
   (crate was 1.27× on the permutation).
3. F128 mul: polyval's R/F 4-CLMUL+1-reduction trick (their fixed-H path,
   2.1 ns/block) could inspire a *std-only* rework of our variable-mul
   reduction chain — algorithm port, not a library adoption.
4. gf128/binius: re-check the ecosystem after it (re)publishes real crate
   contents.

## Update 2026-10-21 (rc103 perf program): rayon ADOPTED for the sparse sum-check provers

The 2026-10-20 row kept our std-only chunked pool for the *fill* shapes it
measured. The proving-rate program reopened the question for a **different
shape**: the twist/RAM sparse sum-check provers (`mprove::memwire` —
`sparse_kv`, `sparse_i1`, `sparse_bitbind`) were fully SERIAL and are 8.2 s
of the 46.9 s sha256-merkle-path prove wall at 4096 (profile-rc102). Their
parallelism is *nested and fine-grained*: per-round row-block reductions
(64 blocks/round × 27+15 rounds per prover × 3+ provers), a two-phase
prefix-offset scan in `sparse_kv`, and column-parallel MLE folds — inside a
pipeline that already runs std::thread regions in other stages. That is
exactly the small-dispatch shape the 2026-10-20 row measured rayon winning
2.7–2.8× (spawn-per-call overhead dominates our `thread::scope` at that
granularity); a persistent work-stealing pool is the right tool, and
re-deriving one in std duplicates rayon-core.

- **Adopted**: `rayon` 1.12.0 (+ `rayon-core` 1.13.0, `crossbeam-deque`
  0.8.8, `crossbeam-epoch` 0.9.21, `crossbeam-utils` 0.8.23, `either`
  1.19.0) — all already vendored since the 2026-10-20 program (same
  provenance table); `Cargo.lock` gained exactly those six entries,
  nothing else.
- **Licences verified**: `vendor/rayon/LICENSE-MIT` + `LICENSE-APACHE`
  and `vendor/rayon-core/LICENSE-MIT` + `LICENSE-APACHE` present
  (MIT OR Apache-2.0, matching the workspace `license` field); crossbeam
  licences re-checked at the pinned versions in the provenance table.
- **Determinism contract**: fixed block boundaries (pure function of row
  count); every block writes its partials to its own slot via ordered
  `collect`; partials combine sequentially in block order. Thread count
  never changes which values are computed. Pinned end-to-end by the
  A/B discipline: proof + public bytes sha256-identical pre/post adoption
  on both headline guests, and across MAGNETAR_THREADS=8/12/16.
- **Pool policy**: `mprove::rayon_pool_init()` — threads =
  min(fill_threads, 16) (cgroup quota; MAGNETAR_THREADS override), built
  once. mpcs keeps its std::thread chunked fills (they won at their shape).
- **Gates**: cargo test 464/464, selfcheck 14/14, wide battery 30/30
  (post-adoption run in the rc103 CHANGELOG).
