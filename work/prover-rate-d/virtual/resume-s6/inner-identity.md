---
kind: evidence
---
# Exact inner construction identity

For each public column c, the old table is B[c] = sum_(t,M) alpha[t,M] sum_r eq(rrow[t],r) M[t,M][r,c]. The new constructor distributes alpha into eq(rrow[t],r), then visits every sparse entry in that row. Associativity/distributivity over F256 gives exactly the same B[c]. Embedded K coefficient multiplication acts separately on both F256 halves. No restriction to a subfield or public/witness satisfaction premise is used.

The constructor does not inspect the witness, satisfiability, segment labels or zero-summand certification. It retains every stored matrix coefficient, including invalid-relation cases, and all source matrices/row geometry. Equal-weight rows are not sampled. Empty rows contribute zero by their actual absence of coefficients. Repeated row blocks would be accumulated independently even without sorted storage. The two relation contributions may execute in parallel because the output reductions use exact characteristic-two arithmetic.

The six-table reference and direct sparse matrix MLE implementation remain independent in the differential property. The production verifier keeps its existing sparse matrix equations. Alpha is drawn in exactly the old position after the outer terminal frame; inner messages, terminal identities, vW, every segment point/value and every consumer receipt are unchanged. Native proof/key/public identity and e16 proof/claim comparisons, rather than the algebraic explanation alone, gate review.

Structural allocation: the old assembly retains six full F256 matrix column tables plus its combined table. The new assembly retains two relation column tables, reusing the binary result for the final combination. Row eq tables are shared within each relation, rather than recomputed separately for A/B/C. This is a source construction statement, not a measured RSS saving or whole-prover speedup. No source regime, parameter, verifier, codec, shared primitive or security gap is changed.
