---
kind: evidence
review_pdf_sources: [{"url":"https://cic.iacr.org/p/1/4/8/pdf","page":7},{"url":"https://zihanhu.cn/assets/pdf/pq-bcs.pdf","page":95,"sha256":"1be128e0e36877a25bab90093b73b5c72b6ca14d1c10d748f1e97cf354aca120"},{"url":"https://www.microsoft.com/en-us/research/wp-content/uploads/2026/10/magnetar-1.pdf","page":34,"sha256":"5118d39ec5cd6e34952862497485aad0d9a34ac0a429baec16349d155fa4395b"}]
---
# Noninteractive B: constructive recovery and interface ledger

**Continuation correction:** the 120.374153999172-bit candidate PCS oracle
budget is an uninstantiated hypothesis. Current source does not discharge its
fixed-terminal-table premise. The scalar terminal equality alone supplies no
oracle authentication for the last evaluation. The decoder and local affine
proximity lemmas remain valid. See [terminal seam](b-terminal-seam.md).

**Complete bound=UNKNOWN; missing theorem premise=source-compatible composed
round-by-round knowledge plus finite noninteractive extraction mapping/constants;
fixed authenticated terminal-table consumer missing in source.**
Keep manifest established security at **0**. This is source/evidence continuation
from f1b9fcf; prior native-session continuity is UNKNOWN.

The constructive route now has a native recovery algorithm and a primary local
knowledge-preserving transition. The remaining whole-system proof is explicit.

| Result | Evidence | Status |
|---|---|---|
| Recover a nearby full row oracle, both native bases and F256 component split | [proof](../../artifacts/noninteractive-b/extraction-proof.md), [Rust](../../artifacts/noninteractive-b/extractor.rs) | Proved conditional sublemma; native controls pass |
| Preserve far-to-near predicate through one fresh fold, error N/2^256 | [Diamond–Gruen Theorems 1–2, PDF page 7](https://cic.iacr.org/p/1/4/8/pdf#page=7), [source mapping](../../artifacts/noninteractive-b/pcs-rbr-route.md) | Primary theorem applies to the mapped row code |
| Handle the fixed first ring-switch coordinate | [pairing argument](../../artifacts/noninteractive-b/pcs-rbr-route.md), native fixed-selector control | Exact invertible pair map; top has nu0-1 random coordinates |
| Account for distinct queries, power batching, sumcheck and glue | [exact rational ledger](../../artifacts/noninteractive-b/ledger.json) | Hypothesis only; fixed terminal premise missing |
| Stop challenge-counter reuse after wrapping | [root proposal](interface-proposal-b.md), [patch](../../artifacts/noninteractive-b/counter-cap.patch) | Tested proposal; production source unchanged |

At the three-opening envelope corner G36/ROM31/RAM0_33, the uninstantiated
oracle-budget scenario evaluates to 120.374153999172 displayed bits. It includes exact distinct-row
miss fractions, local affine proximity, quadratic sumcheck and power-weight glue
terms. Its premises and scope are in the ledger; it is not a full knowledge
certificate. The inherited coarse ten-level proximity budget remains
120.359246690208 bits. Tape weighting remains 309/2^128 at the inherited
logT20/logOutput20 geometry, or 119.728536972096 conditional bits, on the frozen
f1b9fcf snapshot. Root's canonical tape integration 52c1519 changes that separate
conditional budget to 309/2^256. The [read-only shared-source audit](../../artifacts/noninteractive-b/shared-source-delta.json)
binds all 28 inherited core hashes at that revision: only tape, C3 domain and
compact-factor files differ; terminal/PCS/hash/field dependencies remain unchanged.
This does not lift the old snapshot's ledger or certify the new whole system.
The tape and
jointPCS teams retain their required changes.

The whole interactive equation is epsilonI <= epsilonStat+epsilonPCS, where
all real reductions and all three active PCS openings must be represented.
The ledger keeps every unfinished reduction/extractor leaf UNKNOWN. The
[composition map](../../artifacts/noninteractive-b/composition.json) names the
actual shared fields, hash, transcript, producer/consumer functions and upstream
point provenance. The [live inventory](../../artifacts/noninteractive-b/interface-map.json)
binds 268 lexical absorption/challenge sites to source hashes; those sites are
not a count of rounds or adversary queries.

Magnetar's exact source claim is a public-coin ROM argument of knowledge with
expected polynomial-time adversaries and extractors (Definitions 1–2, PDF
pages 14–15). [Theorem 1, PDF page 34](https://www.microsoft.com/en-us/research/wp-content/uploads/2026/10/magnetar-1.pdf#page=34)
uses epsilonStat+epsilonPCS; section 6.1 sets a per-round 2^-120 target. It gives
no concrete QROM query cap or finite quantum extraction loss. A stronger concrete
QROM requirement must separately specify coherent adversary queries, verifier
and extractor overhead, proof count, fixed/adaptive instance timing, extraction
runtime and output-state guarantees. Those quantities remain UNKNOWN. Per-round
error, whole-proof failure at fixed resources and work for constant success are
different meanings of 120 bits.

CDHZ 2025/2166 remains the strongest whole-system route: quantum state-restoration
knowledge plus extractable vector commitments. Latest metadata reports the
2026-03-02 revision. Full latest PDF downloads return HTTP 403; exact attempts
and fallbacks are in [blockers.json](../../artifacts/noninteractive-b/blockers.json).
The author's [Eurocrypt slides, PDF page 95](https://zihanhu.cn/assets/pdf/pq-bcs.pdf#page=95)
confirm adaptive straightline extraction and only an O-notation bound. No finite
constant is imported. The fallback DG theorem advances the source premise while
that paper remains unavailable. DFM's exact multi-round factor and CMS's exact
intermediate database expression and additional oracle-lifting term remain
separate diagnostics. No unbounded SHA256 QROM collision assumption is used.

Verification: a locked offline release build and 26 genuine native controls pass,
including honest PCS verification, wrong point/value, cross-statement, every-byte
multilevel tampering, early commitment/VS/PCS binding, exact transcript framing,
and eight new extractor tests. The latter include 24 boundary geometries.
The counter proposal passes 16 transcript controls; its inherited wrapping
canary fails two boundary controls, and original source bytes are restored.
The inherited 19 calibration refusals remain, with 13 additional refusals for
missing leaves, unsupported theorem constants, missing resources and degraded
native schedules. `--require-full` correctly exits 1.

Rerun from the repository root:

```sh
python3 artifacts/noninteractive-b/check-native-b.py
python3 artifacts/noninteractive-b/security-ledger-b.py
python3 artifacts/noninteractive-b/security-ledger-b.py --require-full
```

Root should review the local source proof and preserve early commitments,
pair-selector/fresh-rho provenance, roots-before-query order and all terminal
consumers while integrating the other teams. The checked counter patch has zero
proof/VK byte delta before exhaustion and no extra hash; its performance delta
is unmeasured. No transcript-chain, hash-width or security-parameter inflation
is proposed. Root owns cross-team review and the full check.

The source terminal premise has a concrete proposed repair: an isolated typed
full-table consumer and strict canonical codec, with six native controls and
three degraded-receipt refusals. At the current final mu=15, its exact raw PCS
payload delta is +1,047,104 bytes; verifier work is O(S*2^mu) and its measured
time delta is UNKNOWN. See the [terminal interface and integration hooks](b-terminal-seam.md).
The proposal changes proof/transcript version and awaits root/PCS-owner review.
No production source change is integrated by this leaf.
