---
kind: evidence
review_pdf_sources: [{"url":"https://cic.iacr.org/p/1/4/8/pdf","page":7},{"url":"https://angeris.github.io/papers/ligerito.pdf","page":13,"sha256":"829f17f2d00a5201494ce77a88e93e4cf883b467960e749c66b3c3cdeb0d8257"}]
---
# Proposed terminal consumer and the oracle knowledge predicate

Scope: an interactive IOR with fixed classical row oracles and genuinely fresh
classical verifier coins. This is an implementation proposal, not an extracted
quantum commitment oracle, not an integrated production PCS, and not a finite
noninteractive knowledge theorem. The actual source's terminal premise is missing.

## Prefix invariant and recovery

For a level-i row oracle M_i, let C_i be the interleaved RS code over E=F256,
with N_i rows, message dimension k_i=2^mu_i and unique radius
t_i=floor((N_i-k_i)/2). Transpose the source matrix when matching the published
interleaving convention. The prefix invariant is bad if the current partially
folded oracle is farther than t_i from its corresponding interleaved code, or,
when a unique decoded message exists, the running public inner-product claim
is false for that decoded message. During a pending cross-level link, keep
both the running residual and the row-consistency residual as obligations.

The conditional native decoder reconstructs the current message whenever it
is near. Pairing K columns into E columns commutes with encoding and preserves
the row metric, including the fixed ring-switch selector discussed in
`pcs-rbr-route.md`. This provides a polynomial-time recovery map in the stated
classical oracle model; its cost does not disappear in a quantum compiler.

For a fresh field fold, Diamond--Gruen Theorems 1--2 imply that a far oracle
becomes near for at most N_i field values, hence probability at most N_i/|E|.
For a near oracle, decoding commutes with every fold because the error-row set
can only shrink. If the inner-product predicate was false, a quadratic
sumcheck transition changes it to true with probability at most 2/|E|. Both
facts apply after conditioning on an arbitrary classical prefix and fixed
oracle messages. They do not assert that queried Fiat--Shamir outputs are
fresh coins.

At a new oracle commitment, a far new oracle keeps the badness obligation.
If the new oracle is near, its decoded table is a fixed candidate continuation
before the query set is drawn. A candidate inconsistent with the old decoded
fold differs on at least t_i+1 old-code rows, by code distance minus t_i.
A far old folded oracle differs from every encoded candidate on at least
t_i+1 rows as well. Thus the queried link misses that discrepancy with error

    miss_i = (N_i-t_i-1)_(S_i) / (N_i)_(S_i).

When a discrepancy is hit, power batching in alpha contributes at most
(S_i-1)/|E| cancellation; subsequent independent linear glue contributes
at most 1/|E|. The scalar claim of a false continuation stays false except
for those charged events. This establishes the useful local cross-level
transition; source hash-chain and vector-query compiler mapping remain separate.

## Why a genuine base consumer is necessary

A terminal sumcheck relation has an evaluation obligation on its witness table.
The existing source's last scalar product equality has no additional table
authentication step. Consequently it cannot serve as the terminal evaluation
premise in the preceding invariant. The earlier B candidate formula omitted
that undischarged premise; its applicability is withdrawn. This observation
uses passive source dependencies and the primary protocol interface, without
constructing invalid production proofs.

The author's Ligerito protocol receives its complete final vector before the
last query set, checks the corresponding matrix-vector equalities and then
checks the remaining inner product against that vector (PDF page 13).
The proposed `TerminalTable` follows precisely that consumer contract:

1. Fix the prior root, geometry, public target weights, running claim, prior
   fold weights and row representation; absorb the
   terminal table before drawing queries. Private fields and an exclusive
   transcript borrow prevent their replacement through this API. The caller
   must derive the fixed context from the preceding honest verifier state;
   this API alone does not prove upstream challenge/target provenance.
2. Draw the same distinct sorted U32/U64 query distribution as the current
   sampler. Its finite retry/oracle budget remains a separate premise.
3. Verify each genuine Merkle row opening with the existing shared primitives.
   Directly check the folded row equals the source-basis encoding of the fixed
   terminal table. Verify the remaining inner product on that same table.

If the preceding oracle was near and the terminal table is its true decoded
fold, a false running claim is rejected deterministically by the direct inner
product. If the terminal table differs, or the folded oracle is far, acceptance
requires the final row queries to miss at least t_i+1 discrepancies. There is
no final power-batching cancellation term and no final unauthenticated scalar.
Thus this proposed consumer closes this local terminal predicate in the fixed
classical row-oracle model.

For an opening with final remaining dimension mu_R, the corresponding proposed
oracle budget replaces the previous field-degree scenario by

    sum_i miss_i
      + [sum_i N_i*theta_i + 2*(mu_0-mu_R) + sum_(i<R) S_i] / |E|,

where theta_0=nu_0-1 at the actual ring-switch interface and theta_i=nu_i later.
This expression presumes the full prefix invariant and correct IOR assembly;
it is not an accepted bound for the unchanged production code. Quantum vector
commitment extraction, strong/relaxed round-by-round compiler conditions,
adversary resources and finite compiler constants remain UNKNOWN.

## Codec, size and verifier implications

The proposed payload is exactly 2^mu_R canonical 32-byte F256 values. Geometry
determines its length, and parsing rejects truncated or extended payloads. The
proposal removes the final mu_R quadratic messages and the final scalar. Holding
all other root/row/path fields fixed gives the exact raw PCS payload change

    delta_bytes = 32*2^mu_R - 96*mu_R - 32.

At current n=36, mu_R=15, this adds 1,047,104 bytes, taking the modeled raw
PCS opening from 1,099,648 to 2,146,752 bytes. At n=19, mu_R=10, it adds
31,776 bytes. These are source-geometry payload calculations, not a proof-wide
benchmark or a claim of meeting the size target. All 31 native schedule costs
are in `terminal-receipt.json`. Parameter optimization belongs with root and
the PCS/proof-size owners; none is silently applied.

The reference consumer evaluates S_R generator rows of length 2^mu_R and the
remaining dot product. This is O(S_R*2^mu_R) field work plus existing Merkle
checks and generator construction; verifier-time delta is unmeasured. The
full vector and public target use O(2^mu_R) memory. A faithful faster evaluator
may reuse the native RS machinery, but it must preserve this same table/query
binding. Merely retaining the current scalar equality is insufficient.

Root must version both proof codec and transcript schedule before integrating
the proposal: terminal-table absorption changes query challenges, even when
mu_R=0 gives zero payload delta. The preprocessing program commitments and
shared field/hash implementations need no change. Six native release tests
pass for genuine openings, altered terminal data and public claims, Merkle
row integrity, phase/shape refusal, transcript sensitivity, and exact codec
length. These establish isolated implementation controls, not complete IOR
or QROM knowledge certification. Production source and root's frozen binary
remain unchanged.
