# attack-commit — baseline microbench (commit leg + kernel ceilings)

Measured 2026-10-25T10:5xZ, beelink2 (gate 1792921716, exit 0), commit 970ceca
(K1 butterfly shift already in; pre-K1 numbers land via the k1-battery
main-worktree A/B). Guest-free standalone bench: `cargo run --release -p mpcs
--bin commit-bench` (MAGNETAR_TIMING=1 MAGNETAR_ROUND_TIMING=1). Raw log:
`baseline-commit-bench.log` / parsed `baseline-commit-bench.txt`.

Caveat: shared-slice run (cpu/wall 3.3-4.0 => ~4 effective cores of the
unit's allowance; load and worker count vary per gate job). CPU-second
attributions are exact; cross-job WALL comparisons need same-slice A/Bs.

## Physical ceilings (1 thread)

| kernel | rate |
|---|---|
| GF(2^128) mul (PCLMULQDQ, independent) | 5.27 ns/mul = 189.6 Mmul/s |
| mul_pow_x + add | 4.16 ns/op |
| Frobenius square (LUT) | 6.77 ns/op (SLOWER than a mul — 16 dependent LUT loads) |
| SHA-256 (SHA-NI) | 3,865.7 MiB/s |
| merkle_node (64B->32B) | 12.9 Mnode/s |
| merkle_leaf 1 KiB row | 2.2 Mleaf/s = 2,181 MiB/s |
| stride-16B gather from 1 GiB | 10.32 ns/el |
| CPU features | pclmulqdq, **vpclmulqdq YES** (2-lane, no avx512f/vl), sha, aes, bmi2 |
| cgroup | cpu.max=max mem.max=max (unit allowance varies: workers 2-16 seen) |

## Extend kernel, 1 thread, lir=3 (rate 1/8), best-of-2, K1 in

| mu | interp | eval | full | ns/out-el (full) |
|---|---|---|---|---|
| 17 | 0.025 s | 0.272 s | 0.377 s | 359.2 |
| 19 | 0.108 s | 1.367 s | 1.556 s | 370.9 |

Attribution at mu=19: eval 326 ns/el; g-split mul-count model = 49 muls/el
x 5.27 ns = 258 ns => **mul-work is 79% of eval; the kernel is
MUL-COUNT-BOUND at a healthy per-mul rate**. interp is 25.8 ns/el (7%).

## Commit leg (whole commit() + open_rows, engine params)

| shape | commit wall | cpu/wall | path | open_rows | notes |
|---|---|---|---|---|---|
| e16 (17,6) 1 GiB cw | 5.96 s | 3.98 | materialized | 0.00 s | codewords resident; open free |
| e18 (19,6) 4 GiB cw | 35.78 s | 3.34 | streamed (wave 32x1) | 19.14 s (cpu/wall 6.03) | HWM 6.8 GiB |

- e18 enc split (MAGNETAR_TIMING): extend 22.88 s, absorb 2.54 s (groups=16);
  leaves finalize + digest tree ~10.3 s. Commit = 64% extend / 7% absorb /
  29% tree+finalize.
- e18 open = the full 64-col re-extend for 149 queries: ~100 of 115 CPU-s
  matches interp+eval of 64 columns (1.56 CPU-s each) — one complete second
  extend pass, exactly the e21 attribution's "lig open q0".
- CPU-s accounting e16 commit: 23.7 CPU-s = extend model (64 x 0.377) — the
  e16 commit is ~100% extend-bound.

## What this decides

1. Kernel work must cut MULS/ELEMENT or MUL COST; copies/XOR are secondary
   (K1 already removed the shift's; ~21% overhead remains: divide_g passes,
   combine, gather).
2. VPCLMULQDQ 2-lane mul => ~2x on the 79% mul share => ~1.6-1.7x extend.
3. The open leg is a pure second extend: a query-set (multipoint) descent
   ~2-2.5x on it; every extend-kernel win applies to both passes.
4. SHA/absorb/tree are healthy (matches paper-parity: do NOT spend on
   multi-buffer SHA first).
5. Whole-prove checkpoints at this HEAD: pending (bench-scale2 e16/e18).
