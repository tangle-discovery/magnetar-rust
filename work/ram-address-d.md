---
kind: check
---
# Full32 RAM: checked defensive proposal

Checked source is **2bffde58b6e330266dd2cb6ede39ae9fa2a0bef2**, on `runs/magnetar-rust-sandbox-20261101d/sandbox-42b839020e3e`, pushed only under the restricted d worker ref. It includes root **bf01850d**, with terminal-v5 joint PCS retained. This is a root integration proposal, not a promotion or a full-system soundness certificate. Established bits remain **0**, target **120**. Global gaps and all historical evidence are preserved.

The active path now distinguishes every byte address below2^32, supports nonzero initial memory at address0 and sparse high addresses, and keeps inactive RAM ports outside the real address space. A new source reduction authenticates the high bits, sentinel and padding against execution columns; a sparse initialization reduction authenticates initial addresses and values against the trusted key. No custom precompile, guest extension, field/hash replacement, query reduction or accepted-address narrowing is used.

## Checked result

- **585 workspace tests pass**, with `cargo test --release --offline --locked --workspace` on the exact source above.
- Offline locked release build, selfcheck, current statement/message binding and FIPS controls pass. Current-binding regression retains proof/output/key/request rejection and the requested instruction ceiling.
- Four honest RAM scenarios pass native preprocess/prove/verify at4096 requested instructions and agree with official QEMU10.0.13 and an independent byte model: distinct address quarters; stack versus its formerly colliding low cell; all load widths and subword stores in the top word; sparse high initial data, word0, partial words, BSS and zero default. Every scenario rejects changed proof, output, key and request (16 controls).
- **48 QEMU/model/native-output comparisons pass**: all15 delivered guest ELFs plus an executable segment ending at2^32, on three exact inputs. Native proofs pass for13/15 delivered guests and the added high-code guest. Existing4096-cycle gates remain OPEN for Keccak4759 and Merkle32653 retired instructions; their limits were not raised.
- Ordinary out-of-range load/store programs fault in the independent model and native interpreter, and the honest prover rejects both. The upper32 effective-address bits are also constrained in R1CS; this is more than a host cast/rejection.
- A fresh checkout/target offline locked build passes; its independent native verifier accepts an honest proof and rejects proof/output/key/request changes from a program-free working directory (not an OS file-denial jail). Paper-scale new-source rate/RSS and independent cryptographic acceptance are UNKNOWN.

Exact data: [checked summary](../artifacts/ram-address-d/checked-summary.json), [source/byte checker](../artifacts/ram-address-d/account.py), [reference runner](../artifacts/ram-address-d/reference.py), [RAM scenarios](../artifacts/ram-address-d/scenarios.py), [workspace log](../artifacts/ram-address-d/final-workspace-tests.log). Raw binary proof archives are deferred; receipts retain their hashes and rerun commands.

## Address and initializer mapping

| Quantity | Exact mapping |
|---|---|
| Effective address | RV64 wrapping sum, required in[0,2^32); lane bits0..2 |
| Real word | Byte bits3..31 become word bits0..28 |
| Inactive port | Word2^29; bit29=1+active; bits30/31=0 |
| Read active | class[LOAD]+class[STORE] |
| Write active | flags.store_en, already constrained to class[STORE] |
| RamWa segment |32 aligned byte-address bits; low3 zero |
| Sparse initial row | Columns0..28=real word index;29..63=0;64..127=u64 value |
| Empty initial rows | Address/value zero; value zero makes them contribute zero |

`InitialImage` merges nonoverlapping partial segments by real word index and emits sorted nonzero words; zero/BSS and addresses absent from the image remain zero. Storage depends on nonzero-word count, not the highest address. The old dense `RAM0_MAX_WORDS` rejection and production dense helper are removed. The old low-address dense representation survives only as a local fixture in historical F128 tests.

RAM uses32 padded word bits in four8-bit chunks. Native geometry at T=2^12 gives RAM Twist bytes91520 for27/3,96032 for30/3 and113864 for32/4. RAM address tables at T=2^20 are384MiB,768MiB and256MiB respectively (increment table8MiB unchanged). The chosen layout has eight address components at n+8 field coordinates, compared with six at n+9; main identity points have n+32 coordinates. Every field value/coordinate is shared F256,32 canonical bytes.

For a source port, all32 claimed address bits are combined with32 independent field weights. Its Boolean-cycle identity is

`sum_j eq(rho,j) * [g(j)*sum_(b<29) gamma_b*SUM_(b+3)(j) + gamma_29*(1+g(j))]`.

A degree3 sumcheck reduces this to29 SUM columns and the gate source(s):31 read and30 write claims against early cm_G. Cycle points are verifier-derived, not supplied by the proof. The two high padding bits are included in the target combination and forced to zero. Initializer geometry is explicit (`sparse_initial`); zero/dense scan instances retain their previous zero-tail rule. Scan initial scalars are additionally checked against verifier-owned zero.

For q in F256^6 and r in F256^32, initial memory is

`prod_(i=29..31)(1+r_i) * sum_rows value_q(row) * prod_(b<29)(1+r_b+address_b(row))`.

The degree30 row sumcheck has r0=log2(initial rows),7<=r0<=29. Each of two queries emits29 address-column plus one compressed-value claim, all opened against **vk.cm_ram0 in the existing joint PCS argument**. Its PCS bit-domain log is r0+7, packed log r0, terminal point width r0+7 (max36). F256 ring switching has r0-1 rounds because its pair view packs256 bits; F128 commitment packing remains128 bits. The key stays155 bytes, flag3 and the new machine/C3 framing separate the sparse layout from historical dense keys.

Minimum128 rows use2048 packed bytes,16384 byte-per-bit bytes and122880 bytes for the30 factor tables; a word at0xfffffff8 costs the same floor as a low word. Factor memory is960 bytes per padded nonzero row. Dense/all-nonzero extremes are unmeasured: a fully nonzero4GiB image would require480GiB just for these factors. There is no high-address guard disguising that resource limitation.

## Degrees, parameters and bytes

The conditional allowed-degree RAM ledger, with Q=2^256, n<=24 and r0<=29, is bounded by `5120/Q + 192/(Q-2)` (about243.625 component bits). Relative to the old27/3 reduction, the extra budget is `2736/Q + 30/(Q-2)`. This includes the changed Twist sumchecks, one-hot terms, the new port tests/batches and both initial row sumchecks. It excludes shared VS/PCS/field/hash/extraction/Fiat-Shamir obligations; it does not establish a full-system bit level. Exact integers and formulas are in checked-summary.json.

Port additions contribute2 linear-batch terms,2n cycle-polynomial tests and6n sumcheck degree units over Q. Initial reductions add60r0/Q. The new source row changes s2 from30 to31 rows; the common8192-row constraint domain is unchanged. Initial RAM0 batching and ring-switch sumcheck degree sum is `2(r0+7)+2(r0-1)=4r0+12`; compared with a dense initial-word log w, its delta is4(r0-w+1)/Q. Independent per-claim batching weights keep that batching error independent of claim count. There are131 additional scalar residuals overall:12 Twist,61 source,58 net initializer. Root must compose the actual joint terminal/extractor terms.

The executable layout audit enumerates15750(a_rom,n,output-log) combinations.14112 fit the existing table envelope;1638 do not (an existing non-RAM geometry limit, not an address restriction). The572 distinct supported G/ROM shapes across initial row logs7..29 give13156 parameter triples. All pass the unchanged149-query,1/8-rate joint query gate; the maximum is six partial levels, exact query error `6*(9/16)^149`, about121.096 conditional bits. G log either stays unchanged or falls by one. Full component codes, suffixes and point widths are in checked-layout-native.jsonl.

Matched top-word proof (52 retired instructions, padded n=6, requested4096): **478140 ->523164 bytes**, +45024. RAM contributes+36608 and joint PCS+8416; every other section is unchanged. The new RAM bundle has88760 Twist bytes,1768/1736 source-reduction bytes, two7912-byte initializer reductions and24 framing bytes. All bytes are conserved from actual serialized honest proofs. Other repaired proofs: quarters520780, stack477392, sparse high/zero/BSS521972; every key155 bytes. Baseline rejects these other three ABI-valid cases, so no before-proof size is invented.

A one-run matched cost diagnostic gives0.979s/51180KiB before and1.133s/61512KiB after on this Sandbox. This is a small-case cost observation, not a speedup, paper-rate result or scale trend.

## Root review and remaining obligations

Apply [memory-source.patch](../artifacts/ram-address-d/memory-source.patch) and the narrow [root-integration.patch](../artifacts/ram-address-d/root-integration.patch) to bf01850d, or inspect/merge the worker ref. Root owns C3, PCS/VK/domain integration and promotion. Shared mfield, mhash and all mpcs files are byte-unchanged from that root source. No release/tag/PR was made by this leaf.

Coordinate the virtual consumer: read component codes124..127, write128..131; RAM point width n+8. Scan codes124/125 still use n+1, so identify components by(code,length). RamWa now owns all32 bits (same32-column allocated cube); old consumers cannot treat bits30/31 as zero. Trace AuxVectors are aligned **byte** addresses with inactive0; Twist is a **word** domain with inactive2^29. The new direct source reduction supplies the precise bridge. Existing virtual/no-virtual-commitment, increment-source, PCS extraction, noninteractive composition and broader ISA claims remain open. Natural-alignment and IMEM-store fault constraints need separate source-bound coverage; host faults alone cannot close them.

The full32 address/initializer path is a checked construction repair conditional on those shared premises. Root review, outside acceptance and current-source paper-scale profiling remain required before promotion. Do not remove the global RAM/generic blockers merely because these honest and rejection tests pass.

## Provenance and continuation

Own Tangle Sandbox is sandbox-42b839020e3e (configured worker branch/refspec; own-ID CLI lookup exits0). Mounted Codex, assigned gpt-6.1-sol/xhigh/subscription; separate effective-backend/materialization attestation was unavailable. Own profile CLI output was not structured JSON; no credentials or raw profile were published. No children or monitors. Applied research-director first, be-ambitious and profile-authoring; canonical skill hashes match retained s5 provenance. Full commission/previous/claims/plan and prior RAM source/state/checkpoint were consulted.

The retained s5 sandbox read was denied HTTP403 by the sandbox-scoped credential. Recovered and reused its bef3f856/ddb48987 commits and checkpoint; no inaccessible diff/process is claimed recovered. Continued on0ee84acd, then merged root bf01850d before the final gates. Compact source step8f875e6f was pushed early. Publication receipts knowledge_search#1 and knowledge_record#2 were pending and not duplicated; publication state is retained separately.

Approach ledger:27/3 baseline measured and insufficient;30/3 measured with higher address-table storage;32/4 selected and checked; compact real-index initializer implemented and authenticated; all32 source bits/sentinel/padding linked; fixed-bound native/R1CS checks implemented. Tuning was not pursued. Remaining cost is shared integration/review and larger-scale resource validation. Total model/subscription spend is UNKNOWN.

Recheck: `env -u RUSTC_WRAPPER cargo test --release --offline --locked --workspace`; `python3 scripts/check-release-baseline.py --out <fresh-directory>`; `python3 artifacts/ram-address-d/scenarios.py --out <fresh-directory> --bin target/release --qemu`; `python3 artifacts/ram-address-d/reference.py --out <fresh-directory> --qemu --native`. QEMU provisioning is artifacts/reference-rv64i/provision.py (pinned download needed once). Benchmark geometry uses the ram_geometry_d and ram_layout_d release examples. The account checker uses the recorded directory names and prints RAM_ADDRESS_CHECKED_PASS.
