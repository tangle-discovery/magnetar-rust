---
kind: evidence
review_pdf_sources: [{"url":"https://arxiv.org/pdf/2003.05207","page":12,"sha256":"73c54083050c9170769ca3cfbe38f05395e4a6db39e4fffa1b8992b59ef824aa"},{"url":"https://link.springer.com/content/pdf/10.1007/978-3-030-36033-7_1.pdf","page":15,"sha256":"01865d489706d5c5e3eea5351ce1f8fe2a35717ba107d541aedc82b2fb6ebdf4"},{"url":"https://link.springer.com/content/pdf/10.1007/978-3-030-36033-7_1.pdf","page":25,"sha256":"01865d489706d5c5e3eea5351ce1f8fe2a35717ba107d541aedc82b2fb6ebdf4"},{"url":"https://www.microsoft.com/en-us/research/wp-content/uploads/2026/10/magnetar-1.pdf","page":34,"sha256":"5118d39ec5cd6e34952862497485aad0d9a34ac0a429baec16349d155fa4395b"},{"url":"https://www.microsoft.com/en-us/research/wp-content/uploads/2026/10/magnetar-1.pdf","page":35,"sha256":"5118d39ec5cd6e34952862497485aad0d9a34ac0a429baec16349d155fa4395b"}]
---
# Constructive noninteractive extraction audit at e51a5ba

**Whole-system knowledge security remains UNKNOWN. Keep `security_bits=0`.**
The source parameters clear the inherited proximity budget. A more concrete
knowledge-premise gap is now identified: Ligerito's primary base case checks a
final vector against encoded rows, while the source ends with an unanchored
proof-supplied scalar. Root and the totalPCS owner have the interface repair
request. Changing the challenge chain alone cannot supply that endpoint.

The new isolated native prototype implements a conservative terminal anchor and
a polynomial-time decoder for complete interleaved oracles, using the current
field, hash and PCS code. It closes local algebra obligations, including the
fixed pair selector in the G opening. It supplies neither an integrated repair
nor extraction from sparse Merkle openings or quantum queries. The remaining
decision is to integrate an authenticated terminal through the PCS owner and
then establish the composed round-by-round knowledge and oracle interface.
See the [source argument and repair contract](../artifacts/noninteractive-a/round-by-round.md).

Run `python3 scripts/security-ledger-a.py`. Exit 0 means the audit and its negative
controls ran. `--require-full` exits 1 while certification remains open; malformed
parameters, source drift, and unsupported declarations exit 2. The
[receipt](../artifacts/noninteractive-a/ledger.json) contains exact rational
numerators and denominators. All comparisons with 2^-120 use integers; displayed
logarithms are informational.

Audited protocol: `e51a5ba`, with the checked `43c609c` audit preserved and root's
later audit integration merged at `2f7ffd8`. The
[bindings](../artifacts/noninteractive-a/source-bindings.json) name every inspected
file and its SHA-256. Changes to those files require a fresh audit. This work edits
only the audit, script, isolated prototype, and evidence. Deployed protocol
parameters and proof bytes change by zero. Virtual discharge, the literal single evaluation argument, and tape field
repair remain with their existing teams.

The field is proof-system soundness engineering. The decisive check is whether a
primary theorem's actual hypotheses yield a concrete bound for this source. The
strongest rival to the present conclusion is that ordinary composition of the
paper's reductions already supplies the missing quantum extractor. The definitions
and transcript interfaces below identify what that rival must establish.

The task, held to that check, is:

```text
Starting from the mounted Magnetar paper and claims, inherited receipts, and
e51a5ba, identify an applicable primary noninteractive knowledge theorem. Check
its field, code, transcript, hash, extractor, instance and adversary premises
against active source. Compute the supported terms exactly, reject degraded
parameters and theorem cases, and preserve UNKNOWN until every premise supports
at least 120 bits. Route changes to shared primitives through root.
```

The paper's claim and the implementation's obligation differ in scope. Magnetar
§6.1 specifies at most 2^-120 soundness error **per round**. Theorem 1 composes
interactive reductions with error εstat+εPCS, then invokes Fiat–Shamir for a ROM
argument of knowledge. Its definitions quantify over expected polynomial-time
adversaries and use an unspecified negligible term. Neither passage states a
concrete QROM extractor, an adversary query cap, or a loss of one factor per honest
challenge. The mounted paper is received 2026-10-09/revised 2026-10-15; the retrieved
Microsoft PDF internally dates itself October 5, 2026. Both relevant passages agree.
See [Theorem 1, PDF page 34](https://www.microsoft.com/en-us/research/wp-content/uploads/2026/10/magnetar-1.pdf#page=34)
and [§6.1, page 35](https://www.microsoft.com/en-us/research/wp-content/uploads/2026/10/magnetar-1.pdf#page=35).

## What computes from the source

| Quantity | Exact expression | Displayed bits | Scope |
|---|---|---:|---|
| One partial PCS level | (9/16)^149 | 123.681174785095 | Unique-decoding parameter budget |
| Ten partial levels | 10(9/16)^149 | 120.359246690208 | Inherited envelope union; conditional on proximity premises |
| Tape fresh weights and direct checks, logT=20, log output=20 | 309/2^128 | 119.728536972096 | Conditional degree union only |
| Complete interactive knowledge error | UNKNOWN | UNKNOWN | Other reductions and PCS extraction need their full premises |
| Complete noninteractive quantum knowledge error | UNKNOWN | UNKNOWN | Theorem, interface, and resource limits unresolved |

The minimum queries for these two proximity budgets are 145 and 149. At 148
queries the ten-level union fails. These reproduce the inherited parameter receipt
without treating its declared security level as evidence. Sampling distinct rows
without replacement can only improve the elementary miss bound: for at most D
agreeing positions among N, the miss probability is (D)_S/(N)_S ≤ (D/N)^S.
This elementary observation does not prove that the source's folded codewords have
the required agreement bound.

The tape row is new source-derived accounting. `tape_sc_tabs` supplies fresh-point
dimensions for its nine checks; `verify_tape` supplies the four direct checks.
At the stated geometry their degree budgets are
20,30,32,20,46,29,33,20,20,23,5,5,26, totaling 309. Each residual is multilinear
in its fresh equality-weight point, so Schwartz–Zippel gives degree/2^128, assuming
the residual was fixed beforehand and downstream evaluation claims are soundly
discharged. The script parses these expressions from the verifier rather than
reading the asserted degree totals in its tests. This is an upper-bound budget
that fails to certify 120 bits; it is not an attack or a proof that stronger
analysis is impossible. The scheduled sumcheck challenges themselves use F256.

## Source interface and regime audit

| Seam | Active implementation | Theorem obligation |
|---|---|---|
| First commitment and statement | `c3::bind_c3_statement` binds full VK, actual PCS geometry, input, output, requested cycles, header, and cmG before reductions | Reuse existing binding repairs; no claim that sensitivity tests prove extraction |
| VS, continuity, register/RAM, router, Shout | F256 challenge/claim interfaces in `virtual.rs`, `state_continuity.rs`, `memwire256.rs`, `memwire_stages256.rs`, `shout_stage.rs` | Exact reduction errors and composed witness reconstruction still required |
| Tape weighting | `memstages::fresh_point` calls the F128 `challenge_field`; direct claims embed those points into F256 | Embedding preserves only 128 bits of sampling entropy; coordinate with tape owner |
| Ligerito scalar algebra | F256 challenges, folded tables split into two F128 components; RS arithmetic remains F128 | Prove soundness and extraction for that extension/split construction, including the base PCS and both adaptations |
| Ligerito endpoint | All mu0 rounds end with proof.w; no final vector check | Implement the primary base case or authenticate a terminal table before applying an IOP knowledge theorem |
| Code basis | Witness commitments use the tensor basis; ROM/RAM0 use Lagrange | Both span degree-<2^μ polynomials on the same distinct tower domain; source tests compare against independent naive evaluation |
| Query draw | Distinct sorted rows, U32/U64 rejection sampling and duplicate retries | Account for the actual random-message interface and every adversarial and verifier hash call; expected retries are not a worst-case cap |
| Transcript | SHA-256 absorption chain; challenges hash state/domain/counter and leave state unchanged; counter uses wrapping u32 | Prove correspondence to the selected theorem's hash chain, rejection streams, framing, and counter range |
| PCS calls | A G opening and separate ROM/RAM0 openings | Preserve all openings in the error/extraction budget; single-argument repair belongs to PCS owner |

The RS basis claim follows from the triangular tensor basis: its b-th basis
polynomial has leading monomial X^b and lower terms, so the change of basis is
invertible. This preserves the Reed–Solomon code space and distance. It does not
establish the entire Ligerito proximity or knowledge argument. The
`tensor_encode_matches_naive_eval`, `tensor_row_matches_encoder`, and
`tensor_same_code_as_lagrange` tests check the implemented identities at small
sizes; finite tests are supporting implementation evidence, not a general theorem.

The readable [author primary paper, §6.2, page 13](https://angeris.github.io/papers/ligerito.pdf#page=13)
requires the prover's final vector before the last query set, followed by encoded
row and inner-product checks. Its §6.5 subfield extension covers the first-round
base-field data, rather than a free terminal scalar. The source's `sample_queries_capped`
also contains no retry limit: it only checks that the desired subset fits the
domain. The new ledger distinguishes raw rejection, duplicate retries and uniform
subset entropy. Its tail estimates assume a fixed prefix and fresh independent
oracle words before counter wrap. They cannot silently become an overhead cap
against adversarially chosen prefixes.

The two repair costs are calculated from all actual parameter schedules and
independently compared with native output. At n=36, retaining the current proof
and authenticating the full last table adds 33,554,432 bytes per opening. Sending
the paper's final vector and removing the remaining 15 rounds and scalar adds
1,047,104 bytes net. The latter changes transcript and wire interfaces and remains
with root/totalPCS. These are per-opening costs, with no new field or hash.

## Primary theorem routes

**Don–Fehr–Majenz (DFM), arXiv:2003.05207v3, 7 March 2022.** Definition 11 and
Corollary 13 use c1=H(0,x,a1), ci=H(i-1,c[i-1],ai). For n challenge rounds and Q
quantum queries, summing their inequality over instances gives

```text
a = n! / (2Q+n+1)^(2n)
p_interactive >= a * p_FS - n!/|C|
p_FS <= ((2Q+n+1)^(2n)/n!) * (epsilon_interactive + n!/|C|).
```

The script computes this exact inversion. It needs the theorem's mFS interface
and a suitable quantum interactive proof of knowledge before transferring
knowledge. Current source has neither a completed mapping nor that extractor
certificate. The generic multi-round factor is unsuitable for treating all honest
draws as a small linear multiplier. Scenario round counts in the receipt are
hypothetical, never inferred to equal the source count.
[Definition 11/page 11 and Corollary 13/page 12](https://arxiv.org/pdf/2003.05207#page=12).

**Chiesa–Manohar–Spooner (CMS), ePrint 2019/834, 14 January 2020 full version;
published TCC 2019.** Full-version Theorem 8.6 needs round-by-round knowledge.
It yields extraction Ω(μ-t²k-t³/2^λ), with total t including oracle-game conversion
overhead. The paper's §8.6 requires a stronger round-by-round property when
challenge messages are outside the hash chain. Current source has exactly the
relevant feature: challenge draws do not enter the subsequent absorption chain.
An applicability proof must handle it and the vector query/rejection interface.
The published [§2.9, PDF pages 15–16](https://link.springer.com/content/pdf/10.1007/978-3-030-36033-7_1.pdf#page=15)
confirms the knowledge scope; [Lemma 9, page 25](https://link.springer.com/content/pdf/10.1007/978-3-030-36033-7_1.pdf#page=25)
supplies an explicit compressed-database lifting constant. The indexed official
[full version §8.5.1, printed page 43](https://eprint.iacr.org/2019/834.pdf#page=45)
gives 6(t²ε+4t³/2^λ) for its intermediate database soundness game. The ledger
computes this **intermediate** expression; its values exclude oracle-game transfer
and knowledge-extractor constants. It cannot certify the source's knowledge error.

| Assumed total t | Intermediate bits at S149 | Smallest S for this intermediate expression ≤2^-120 |
|---:|---:|---:|
| 1 | 117.774284189487 | 152 |
| 2^16 | 85.774284189487 | 191 |
| 2^32 | 53.774284189487 | 229 |
| 2^40 | 37.774284189487 | 249 |
| 2^64 | Bound exceeds one | No S with 256-bit digest |

Every row assumes, without establishing it, k or ε bounded by the ten-level
proximity union. These are sensitivity calculations, not proposed certified
parameters. The full-version theorem uses a round-by-round error; an ordinary
interactive union bound cannot silently substitute for a round-by-round knowledge
proof. In particular, grouping the many query draws into an IOP random message
and handling selective oracle queries needs a justified reduction.

**Later work, checked for legitimate applicability.** Chiesa–Di–Hu–Zheng,
ePrint 2025/2166 (latest metadata revision 2026-03-02), Eurocrypt 2026,
provides a route through quantum state-restoration security and adaptively secure
straightline extraction. Its [primary abstract](https://eprint.iacr.org/2025/2166)
confirms those premises. The accessible Springer chapter is a subscription preview;
official PDF downloads return HTTP 403. No concrete theorem or constants have
been imported from the abstract. Next: retrieve the full latest paper and check
its exact BCS/commitment/extraction interface. The separate
[quantum IBCS paper](https://arxiv.org/abs/2411.05360) concerns an interactive
standard-model compiler and cannot by itself discharge noninteractive FS loss.
Classical special-soundness Fiat–Shamir results also require an extractor mapping;
their classical oracle bounds do not establish QROM security.

## Hash width and the meaning of 120 bits

An honest prover's hash-call count is not an adversary query limit. A concrete
claim must state Q, verifier/extractor overhead, allowed computation, number of
proofs, and whether instances/VKs are selected before or after oracle access.
CMS's stated fixed-instance guarantee does not automatically imply adaptive
preprocessing security. Polynomial-time/negligible asymptotics do not fill in a
numerical Q at a fixed parameter.

SHA-256's 256-bit output supports full F256 challenges, but this says nothing by
itself about a concrete quantum collision advantage. The intermediate CMS hash
term is 24t³/2^256; at t=2^64 it alone is 2^-59.415037499279. To put this single
term below 2^-120 at that t requires at least 317 output bits, before other terms.
A standard hash with wider output can change that budget; changing the field
alone cannot. Conversely, a generic quantum collision algorithm's roughly
2^(λ/3) query scale is a collision resource estimate, not a demonstrated zkVM
forgery. Fixed-root second-preimage reasoning cannot silently replace the
chosen-commitment collision/extraction game of the selected theorem.

Here “120 bits” must be qualified. Per-round error 2^-120, whole-proof failure
probability 2^-120 against a specified query budget, and roughly 2^120 work to
achieve constant success are different propositions. A ROM/QROM analysis also
models the chosen standard hash as an ideal oracle; it is not an unconditional
standard-model theorem about SHA-256.

## Verification and handoff

The executable audit computes exact parameter and tape-weight terms and rejects
28 degraded controls, including a coordinated S148 source/manifest change, NaN
and missing inputs, invented additive QROM theorem, missing premises, source
drift, and a falsely lifted tape field. Its small known-answer arithmetic controls
exercise the formulas independently of the target rows. The retained default
receipt is an assessed **partial audit**, not a full soundness result.

Native support checks pass on the bound protocol source: 6 tape checks, 13
transcript checks, 9 tensor-code checks, 3 PCS identities and 1 wrong-statement
rejection check. The isolated decoder/anchor has 14 positive cases and rejects 21
degraded controls; all 31 schedule costs agree with independent Python arithmetic.
The tape suite includes honest
round-trips and tamper/short-output rejection. Run `python3
artifacts/noninteractive-a/check-native-a.py`; the [native receipt](../artifacts/noninteractive-a/native-receipt.json)
binds commands, toolchain, and log hashes. These finite checks support the source
audit and leave the theorem premises open. Literature access outcomes are in
[literature.json](../artifacts/noninteractive-a/literature.json). A terminal-anchor
repair is now justified by the primary algorithm; the prototype remains isolated
pending root/PCS coordination. The immediate dependency for root is that endpoint,
the composed IOP knowledge theorem and source interface mapping, followed by
explicit adversary/query limits. Keep
the existing required gaps open while the three implementation teams finish
their premises. Re-run the audit after integrating their exact source revisions.
