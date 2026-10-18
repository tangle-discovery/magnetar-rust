# Headroom probe beyond 2^20 (audit scheme, Lab host)

Largest-fitting-cycle-count probe (assignment: "aim 2^20; record what fits").
Guest sha256-merkle-path (the heaviest committer of the 15 at natural size),
zero seed, same binaries as the baseline run:

| cycles | prove wall | peak RSS | proof bytes | verify (whole process) |
|---|---|---|---|---|
| 2^20 | 0.730 s | 169.2 MiB | 15,810 | 1-2 ms |
| 2^21 | 1.266 s | 334.3 MiB | 16,322 | 1 ms |
| 2^22 | 2.608 s | 670.4 MiB | 16,410 | 0-1 ms |

Scaling is linear in T for prove time and RSS (as expected: the audit tree is
T leaves + log-levels) and logarithmic for proof size and verify time. 2^20
fits with two orders of magnitude of headroom; the binding ceiling on this
host would be ~2^24-2^25 (RSS 2.7-5.4 GiB) — far past the paper's 2^22-2^24
Table-3 range. C3 will re-probe: its Ligerito commitments + F256 folded
tables are the new RSS driver, and 2^20/6 GiB is the paper envelope to watch.
