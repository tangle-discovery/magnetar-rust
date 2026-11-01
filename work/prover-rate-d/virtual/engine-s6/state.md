---
kind: process
---
# Packed VS construction repair in progress

Current physical Sandbox sandbox-51acfdecd100 / native6ab40905d15e; preceding source and all six exact consumers are preserved. Baseline target/release was copied before any source changes.

Own crates/mspartan/src/{virtual.rs,sparse_outer.rs,zbits.rs}; propose no shared C3/field/hash/transcript/msumcheck changes. Hypothesis: reuse the instance-folded witness for all exact segment claims, and compute Boolean outer round0 with128-lane bit matrices and full-F256 public weighted reductions. Rival: field/linear-image work elsewhere dominates or bit transpose erases the gain. Decisive observations: byte-identical full VS proofs against baseline, dense/scalar property equivalence (including invalid relations), exact consumer/residual-auth gates, matched uninstrumented true2^16 VS comparison.

Packed path stays bounded per128-row block: no full F256 instance cube, no challenge truncation, no proof/point/domain change. No complete RAM-address correctness, security closure, rate-table result or C3 activation is claimed. Root integration authority retained. Prior Knowledge#4 pending; no duplicate/store mutation will be attempted while unresolved.

Checked step1: packed128 initial binary matvec/residual masks and exact segment-claim reuse implemented. All56 mspartan properties PASS, including multi-block128-lane equivalence to dense/scalar engines, poisoned unused bits, and full-F256 restriction-vs-refold. Locked offline build/selfcheck14/current-binding/native honest-rejection and14-leaf residual authentication/program-free replay PASS. Entire store-sweep C3 proof remains byte-identical835768B.

Three serial paired uninstrumented true-trace VS observations at padded2^16/retired46057 give medians5.521743275s baseline and4.777725730s candidate, ratio1.1557263 on this SAME Sandbox. VS proof10732B and all28 exact claims remain byte-identical across all pairs. CPU/RSS receipts cover the whole bench process, not an attributed VS-only CPU measurement. Root must independently remeasure before crediting any full-prover gain. Pilot baseline11.60s overlapped compilation and is excluded.

Next architectural action: eliminate duplicated instance-fold boundary and exploit source-derived64/128-bit K linear forms before full-F256 early folds. Their correctness must be proven against unchanged scalar/dense references; no field, msumcheck or shared C3 interface change is proposed. Saved failures are compiler/harness setup only; exact logs retained. All regime gaps/zero-slot removals remain open; no stage repair is delayed by generic gates.
