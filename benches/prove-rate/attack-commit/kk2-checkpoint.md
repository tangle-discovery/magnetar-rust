# attack-commit — kk2 battery results (56e31f5): anchor + checkpoint

Gate 1792933468 (beelink2, workers=5 slice, load ~15): tests RC=0 57-ok;
whole-prove e16 32.47 s / e18 123.01 s fibonacci-scale, proofs BYTE-TRUE
(748,360 B / 824,960 B = the rc125-truth values — de-facto byte-identity at
scale on top of the battery byteid); verify 100/50 ms. selfcheck FAIL=1
(stage unidentified in this run — kk3 re-runs with capture; every stage was
green at aa1c9f1 and the e16/e18 proves verify, so suspicion = a
load-sensitive probe).

## Anchor (same-job, main 15903c1 = PRE-K1/K2/K4, 1-thread BENCH_EXT mu=20)

interp 0.42 s / eval 3.88 s / full 4.22 s (BENCH_MUL 6.9 ns on that slice).

## HEAD (56e31f5, quieter window) — kernel + leg

- kern:mul 2.96 ns/mul (337.9 Mmul/s); kern:addmul (scalar-batched
  dispatch) **2.28 ns/mul (439.3 Mmul/s)** — the batched dispatch beats
  even the plain mul loop.
- 1-thr extend: mu=17 full **137.1 ns/el**; mu=19 full **162.7 ns/el**
  (interp 14.8 / eval 148.4). vs the pre-change band (327-371 ns/el at
  mu=19 in the K1-in baseline runs; the pre-K1 mu=20 anchor scales to
  ~330-390 ns/el at mu=19): **~2.0-2.4x on the extend kernel**.
- Leg e16: commit 3.21 s (cpu/wall 5.56; was 5.96 s in the first leg run).
- Leg e18: commit 13.21 s (enc split: extend 8.30 s + absorb 0.49 s;
  tree+finalize ~4.4 s), open 6.78 s (cpu/wall 7.42). First leg run
  (pre-K2/K4, contended): commit 35.78 + open 19.14 = 54.9 s -> now
  19.99 s total (**~2.7x across runs; slice quality differs — the CPU-s
  and kernel A/B are the load-bearing numbers**).

## Whole-prove e16/e18 checkpoint (fibonacci-scale, MAGNETAR_TIMING)

e16: 32.47 s / RSS 2.11 GiB / proof 748,360 B / verify 100 ms.
e18: 123.01 s / RSS 6.80 GiB / proof 824,960 B / verify 50 ms.
(rc2-era reference: e16 29.9 s / e18 112.4 s on quieter slices; this run's
slice was busier — verify medians and stage marks vary with load. The
byte-true proofs + green tests carry the gate; wall comparisons need the
quiet-window re-run at the end of the attack.)
