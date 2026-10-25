# attack-commit — kk4: same-job 1-thread kernel A/B (the honest unit)

Gate 1792934939 (beelink2, back-to-back same job): c934a28 (K1-only) vs
HEAD (af795f1: K1+K2-batched-scalar+K4). `commit-bench --extend`, lir=3.

| shape | ns/out-el K1-only | HEAD | ratio |
|---|---|---|---|
| mu=17 interp | 17.1 | 14.1 | 1.21x |
| mu=17 eval | 162.5 | 131.3 | 1.24x |
| mu=17 FULL | 226.9 | 145.8 | **1.56x** |
| mu=19 interp | 25.0 | 15.9 | 1.57x |
| mu=19 eval | 222.8 | 161.5 | 1.38x |
| mu=19 FULL | 255.2 | 182.6 | **1.40x** |

(The full-vs-parts mismatch at mu=17 base = warm-buffer best-of variance.)

Composition view: pre-K1 anchor (main 15903c1, BENCH_EXT mu=20, same-day
different job): full 4.22 s = 503 ns/out-el at mu=20 (~480-500 ns/el
mu=19-equivalent) -> HEAD 182.6 = **~2.6x vs pre-attack**, of which K1
(copies) then K2 (batched scalar dispatch; VPCL measured slower and
defaulted off) then K4 (open side). The same-job K1->HEAD pair above is
the conservative in-job number.
