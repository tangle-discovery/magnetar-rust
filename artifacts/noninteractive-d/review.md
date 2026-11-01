---
kind: evidence
---
# Independent terminal and joint-PCS source review

Reviewed production442edfa (terminal-v4) and isolated
e928eeb78f175168a0f96ca89fbf824ccdee9c03 (c040dc1 production code,
totalPCS+terminal-v5). Root main was not changed. This worker's only production
proposal is the narrow nested serializer shape check in evalarg/total.rs.

**Assessment:** the repaired terminal and joint algebra/statement assembly are
consistent under the stated full-oracle public-coin premises. No accepting
verifier defect was found in the reviewed construction. This is not a complete
knowledge/Fiat--Shamir certificate or an outside-expert acceptance. The compiler
and global reduction premises below remain blockers.

## Findings

| Item | Evidence and disposition |
|---|---|
| Typed serializer boundary check (robustness, repaired on worker branch) | On the candidate, adding a terminal root while removing one terminal field preserves total length, so `TotalProof::to_bytes` returned bytes for a malformed typed object. Both typed and decoded verification rejected. `terminal_shape_ok` now checks roots, row/path vectors, path depth, rounds and disclosed-vector length before serialization. Balanced path-length transfers also reject. This changes no honest encoding rule. Before/after controls are retained; no verifier acceptance is claimed. |
| First coordinate / field support | `pair_fold_claim` is a deterministic K-pair isomorphism scaled by A, not a random E coordinate. Only the remaining fresh E coordinates enter the tensor loss. See the distance-to-code proof in pcs-argument.md. |
| Generic evaluation API scope | `evalarg::verify` and `total::verify` accept externally supplied points. The oracle knowledge argument needs low coordinates fresh after the roots. The active C3 ring-switch/joint paths provide the relevant public-coin sequence; the generic API alone does not enforce that security premise. |
| Challenge/auxiliary-message interface | Joint top paths enter the absorption chain; canonical Ligerito paths do not. Those paths are authenticated auxiliary responses, and the final scalar is checked redundancy. A compiler must map this exact interface, including challenge squeezes outside the absorption state, rather than assume a different transcript. |
| Whole-system security | Full-oracle PCS recovery is conditional on an interface not yet supplied by the Merkle/QROM extraction argument. Other C3 prefix relations and virtual consumers remain open. Established bits stays0, target120. |

## Mathematical and statement checks

The bottom F256 vector in terminal-v4 is fixed before its final query set. Its
size comes from validated parameters. The verifier independently folds it at
the remaining coordinates and checks both equality to the redundant wire scalar
and the final product identity. This supplies the formerly missing final oracle
evaluation; it is essential to the conditional continuation argument.

The new joint H table places each original low fold on a disjoint suffix
subcube. The compiled layout uses low data variables and high suffix variables,
matching the verifier's public suffix factors. Each basis row is evaluated in
the source table's actual Tensor/Lagrange basis. Pair splitting H and prepending
the selector c gives exactly one terminal claim on its native K table.

For k original tables, the extra joint algebraic loss is conservatively
sum(q_i-1)/|E| + k/|E| + 1/|E| + 2*log2(|H|)/|E|.
The independent mixers are sampled with no interposed prover message. Both
the nonzero row-residual polynomial degree and the degree-two sumcheck bound
use full E challenges. The far-oracle terms additionally depend on actual
theta_i*N_i/|E|; they do not disappear when all source rows are queried.

`pcs::total::verify` constructs the exact ordered witness/ROM/RAM0 list from
verifier-owned claims, key roots and derived parameters. Missing tables cannot
be selected by a proof. C3 binds the complete key, original roots, geometry,
public instance and requested cycles before reduction challenges. The joint
layer additionally binds labels, bases, dimensions, query/rate parameters,
roots, points and values before H and its queries. The active C3 call path has
three batching/ring reductions, one joint sumcheck and one canonical terminal
Ligerito object; it contains no three independent input-root Ligerito objects.
The extension is explicit and does not become a paper theorem just by naming it
one argument.

Preprocessing returns the exact packed column-major ROM bit table and the exact
packed initial-RAM bit table committed by the key. Static claims are padded to
that table geometry by the same rule in prover and verifier. The key remains
155 bytes. No program or witness table enters the joint verifier.

All wire lengths are derived from verifier-owned geometry. The joint decoder
checks total length before row allocations, uses fixed row/path/round counts,
and delegates the final section to the canonical terminal decoder. The worker
patch additionally prevents a malformed typed terminal from shifting those
boundaries during serialization.

## Native evidence and limits

Independent worker runs use Rust1.90.0 with RUSTC_WRAPPER unset, locked offline
dependencies and this sandbox's native CPU. The inherited four joint scenarios
pass. The nine inherited extractor/fold/terminal scenarios pass: six recovery,
two fold/pair, one terminal scenario (the last covers six honest and thirty
modified cases). The worker's three new scenarios pass: native root-bound joint
recovery, balanced-codec controls, and all31^3=29,791 canonical size triples.
Affected libraries pass129PCS tests (one ignored) and81mprove tests. Full
workspace and CLI receipts are recorded separately when finished; this page
does not import root's old protocol results.

The native reconstruction recovers each source message at the unique-radius
boundary, checks the shared restriction, rejects stale roots and wrong claims,
and accepts arbitrary unused shared-subcube entries. It consumes full oracles;
it does not turn sparse Merkle paths into a witness. Tests validate identities
and implementation controls, not a cryptographic theorem by enumeration.

## Exact remaining premises for root

* Complete immutable row-oracle handles extracted from the actual framed
  Merkle/hash interface, including public preprocessing and adaptive instances.
* All global C3 reduction prefix predicates, witness reconstruction and genuine
  virtual consumers. The PCS theorem assumes the source-point distribution
  from those earlier reductions; it does not certify them.
* A source-compatible strong/relaxed round-by-round theorem for the actual
  rejection sampler and same-state challenge expansion.
* A complete primary noninteractive compiler theorem, its finite losses and
  oracle simulation, keeping adversarial resource dependence explicit.

Retain every unrelated fixed-budget guest, source-regime and release blocker.
No performance tuning, parameter relaxation, manifest increase or promotion is
part of this worker result.
