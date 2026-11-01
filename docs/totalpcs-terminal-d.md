---
kind: evidence
---
# Shared evaluation construction on the terminal-bound protocol

This candidate keeps the witness commitment and the two static verifying-key roots. It replaces their three independent PCS evaluation arguments with one authenticated joint sumcheck and one shared canonical Ligerito terminal. It is an explicit multi-oracle extension of the existing construction. Correctness tests alone do not establish its extraction or whole-system security theorem.

Each table first reduces all of its claimed bit evaluations through the existing batching and ring-switching reductions. Their outputs are verifier-owned statements `(label, parameters, root, point, value)` for witness, ROM and initial RAM, in that order. The shared prover folds each table at the low point coordinates, places the resulting F256 vectors on disjoint suffix subcubes of H, and commits the F128 component split of H. That internal folded root is fixed before any row queries.

After authenticating each original root's queried rows, the protocol draws independent alpha, lambda and gamma values. For table i it forms a coefficient polynomial

`g_i(b) = lambda_i eq(point_i.high,b) + sum_j alpha_i^j L_i(query_ij,b)`

and a scalar

`C_i = lambda_i value_i + sum_j alpha_i^j <row_ij,eq(point_i.low)>`.

The joint sumcheck checks `sum_x H(x) g(x) = sum_i gamma_i C_i`, where each subcube of g contains `gamma_i g_i`. The verifier computes g at the terminal point using public suffix equality factors and the appropriate tensor or Lagrange row evaluator. It then reduces the terminal value of H to one claim on its F128 component split and verifies that claim with the canonical terminal-bound Ligerito implementation. There are no independent original-root Ligerito proof objects in this C3 path.

All original roots are already bound in the complete C3 statement prefix. The joint argument additionally absorbs the ordered labels, full parameters and bases, roots, points and values before the folded commitment and queries. All round messages precede dependent challenges. C3 advances to `magnetar-m3-c3-requested-cycles-tape-f256-totalpcs-terminal-v5`; the joint section uses a distinct format marker. Existing proofs are incompatible. The verifier derives the complete three-table list and all residual claims itself, with no program or witness access.

The root integration reuses the canonical terminal byte model. The worker's earlier manual accounting did not include the newly revealed bottom vector; that omission is corrected before checking this candidate. Geometry fixes every codec length, including small fully opened source oracles. Parameter checks charge one partial top level per original oracle and every partial level of the shared terminal, and reject an S149/rate1/8 conditional query union above 2^-120. This parameter gate is not a full-system certificate.

Conditional field accounting for k original tables adds at most `sum_i(q_i-1)/2^256` for alpha isolation, `k/2^256` for lambda isolation, `1/2^256` for gamma mixing, and `2*log2(|H|)/2^256` for the joint degree-two sumcheck. This is a conservative public-coin decomposition under fixed committed oracles and the existing reduction premises. It excludes original per-table batching/ring switching, proximity and folding/extraction premises, Merkle binding, and the noninteractive compiler. Those obligations remain open. The component split and suffix lifts are exact identities.

Native checks must retain honest verification, changed source roots and evaluation claims, altered top rows/paths, missing tables, transcript-prefix changes, joint round and terminal changes, truncated or extended codecs, full C3 binding and the strict instruction ceiling. The matched full-proof ledger and release gates must use the source with this terminal repair, rather than importing results from the worker's older protocol. No speed, proof-size gain or 120-bit certification is claimed here.

The independent noninteractive review supplies a [conditional full-oracle
argument](../artifacts/noninteractive-d/pcs-argument.md) for the extension, with
the deterministic first coordinate treated as an exact pair embedding. Its
native inventory covers all29,791 canonical triples with each original packed
table log length6..36. The actual shared schedules have at most six partial
query levels. The coarse query union plus the audited PCS field terms is
conditionally121.096212284374bits; this excludes earlier reductions, Merkle
extraction and the noninteractive compiler. The maximum PCS field numerator is
78,270,563,309 over2^256 under those explicit oracle/challenge premises. The
[exact arithmetic receipt](../artifacts/noninteractive-d/pcs-ledger.json) keeps
the manifest at zero established full-system bits and names every missing
premise. This stronger conditional count does not replace the full certificate.
