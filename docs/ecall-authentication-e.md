---
kind: check
---
# Full-width ECALL output-length authentication — run e

The production prover now authenticates the value of x11 read by ECALL and proves the output-length range. This closes a concrete component obligation. It remains conditional on architectural register-address binding and the shared PCS; end-to-end established security remains 0, target 120. The outside success check still fails Keccak at the unchanged 4,096 retired-instruction ceiling.

EC_A1 is x11 before every cycle. Registers begin at zero. For random full F256 bit point q and cycle point r after the witness commitment, the prefix identity is `A1(q,r) = sum_s LT(s,r) WaLo(3,s) WaHi(1,s) IncRegs(q,s)`. The n-round degree-four sumcheck produces obligations on the existing write selectors and increment plus the existing Alu columns. All obligations enter the same joint MosaicPCS evaluation argument. The source does not introduce another commitment or evaluation argument. The conditional local error is bounded by `(6 + 5n)/2^256`; that calculation does not supply the missing whole-system extraction or Fiat–Shamir argument.

The 64-bit slice is unaligned in Alu. Its 16 source pieces name the verifier-derived full subcube index and dimension. Two Alu cubes share their segment code and size; selecting the first matching pair would authenticate the wrong source. The PCS adapter now validates an explicit component selector. A future direct-only layout must preserve or explicitly remap that index.

The arithmetic relation adds 61 rows: on ECALL emit, bits 4..63 of the full register must be zero, and exactly one of output lengths 1..8 is selected. Other rows retain their ordinary values. The joint transcript domain is versioned for this construction. The key remains 155 bytes, with a changed relation digest.

The paired native guest executes all eight output lengths, repeatedly changing x11. Both proofs have 21 retired instructions, 32 trace rows, the same public output, and requested ceiling 4,096. These short executions test semantics and byte accounting; they do not establish long-trace scaling.

| Section | Before bytes | After bytes | Change |
|---|---:|---:|---:|
| requested_cycles | 4 | 4 | +0 |
| VS | 7828 | 7828 | +0 |
| registers | 41544 | 43048 | +1504 |
| RAM | 68168 | 68168 | +0 |
| tape | 25880 | 25880 | +0 |
| scan | 19224 | 19224 | +0 |
| state | 1944 | 1944 | +0 |
| shift | 5000 | 5000 | +0 |
| store | 3668 | 3668 | +0 |
| Shout | 3544 | 3544 | +0 |
| Mosaic | 258864 | 258864 | +0 |
| Framing | 60 | 60 | 0 |
| Total proof | 435728 | 437232 | +1504 |

All 1,504 added bytes belong to the composite register section. Every other section retains its length, including Mosaic; transcript-dependent contents change. Native decode/encode, complete raw-span accounting, honest acceptance and changed proof/output/key/request rejection pass on both sides. The staged receipt truthfully records tracked activation changes before their commit; production source equivalence between staged fcf7fad and integrated 95603f8 was independently checked. The exact current profile uses the clean committed production tree at fd909ff.

Checks: three focused source/range scenarios; 592 workspace tests passed, none failed, two ignored; locked offline release build; native selfcheck 14/14 with no skips; current binding; 34 FIPS reference outputs. The scenarios independently evaluate every returned claim against its real source, test high limbs and changes to each of the 64 source bits, and cover all 256 low-byte lengths plus 480 high-bit aliases. The main build repeated the release controls after integration.

The [exact current stage profile](prover-profile-e.md) uses the same genuine 65,536-row workload and seed as the baseline. Its 960,668-byte proof is 3,264 bytes larger; this is consistent with 16 rounds rather than five in the short native pair. There is one observation per source, with scheduling variation; no causal throughput gain or regression is inferred.

Raw proof/key/seed/ELF, before/after anatomy, commands, binary and production-file hashes, release controls, full test logs, stage events and process samples are in the [verified evidence archive](../bench-results/e/a1-evidence/manifest.json.md). Each extracted file was independently rehashed. Frozen executable bytes are excluded; source/compiler/build and executable hashes are retained.

Next dependency: bind the existing register and RAM selector bits to execution columns, then integrate caller-owned virtual consumers and direct-only commitments. Until these premises and the full security composition pass, this is a component repair within a research prototype.
