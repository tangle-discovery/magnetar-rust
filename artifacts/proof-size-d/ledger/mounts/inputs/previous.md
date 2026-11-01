New presses resolve and freeze main’s checked record at registration. Historical baseline: published 22a rc4 `2adaf6dbf3970e26cab0708dea9020fa56364544`: its v7 public tag gate passed 15/15 on 2026-10-26 at09:40:46Z, with a548,124B proof and173.30ms verify at the check’s4,096 cycles. GitHub’s tag matches that commit. It carries the Route A tensor-basis merge; its phase3 measurements were still in flight when tagged. Treat it as a measurement candidate: public correctness is established, paper-scale speed, size, memory and full scientific acceptance remain unqualified. Retain rc3 `112c26573e242ca91f60ab1f885e1ca956c6faac` as the pre-Route-A baseline.

Retain rc2 `15903c122ea2470887e2bf9f04aaa49e5b93c0f7` as the measured GLM baseline. Its best checked score is 0.833: public workloads 15/15, check proof 548,124 B, check verify 46–53 ms, hidden verify growth 11.51x against at most 8x. Separate 2^20 performance probes measured 948–1,203 cycles/s; these are different measurements, not a 2^22 paper-rate result. Retain inherited evidence and unresolved gaps.


Continue magnetar-rust-20261021c from code tag `magnetar-rust-20261021c/rc125`, commit `b07ba242a873998b2c9e3c2599c28bcc703fa532`. It includes rc123 plus 16 commits, with none behind. The rc5 pages release (`b6fe8807d80a`) declares this code. Its full check has no verdict; the public tag gate passed 15/15 workloads. Do not treat the old final.json choice of rc4 as the best code.

The immutable rc5 evidence is carried as mounted Sources; read these before staffing work:
- `inputs/sources/handoff.md`: rc5's `pages/magnetar-rust/handoff.md`, including the rc125 account. The code fork also retains its own `handoff.md`.
- `inputs/sources/v6-battery.md`: rc5's `pages/magnetar-rust/benches/v6-battery.md`, including true-trace ladder rows 2^18 through 2^21.
- `inputs/sources/gaps.json.md`: rc5's `pages/magnetar-rust/gaps.json` code page; preserve both declared non-required gaps and assess their evidence.
- `inputs/sources/open-blockers.md`: rc5's `pages/magnetar-rust/review/open-blockers.md`.
- `inputs/sources/provenance.json`: exact page commit and byte hashes.

The unresolved referee dispute `c309bb08b9af` remains open: the stated 2^14-to-2^16 ratio spans two doublings. Carry its evidence and uncertainty; do not drop the blocker or declare the dispute resolved. The prior referee ledger reports vs:outer 84.9 s to 4.48 s at T=2^16 and 1.92x per doubling; those are the run's measurements, not a new referee ruling.

The check's remaining unknown was the prove needed for the 2^20 verify-time probe, stopped at 300 s. Drew approved the longer prove budget for that test, recorded in ruler.md. The rc5 battery reports a green true-trace fibonacci 2^21 at 2,341 s, 13.98 GiB and 1,013,796 proof bytes on GTR; the 2^22 attempt was halted unmeasured. Do not compare different machines as a measured speedup.

Runtime paces barren continuations instead of settling them. Build, test and measure in allocated Tangle sandboxes; the frozen official check still uses maintained Beelink admission so its numbers compare with22a. GTR remains read-only for executable research work. Preserve source, native traces and proof artifacts. Wait for allocated capacity and subscription seats; do not take seats from running work.
