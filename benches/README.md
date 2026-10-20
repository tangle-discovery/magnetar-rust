# Magnetar benches — measured results, one row per sweep

Re-run the committed harness per release tag:
- `scripts/bench.sh --tag <tag>` — per-workload metrics at gate parameters
  (all 15 guests, `--cycles 4096 1048576` default; floor semantics apply).
- `scripts/bench-scale.sh --tag <tag>-scale-<date>` — paper-scale sweep:
  prove+verify at T=2^12..2^20 (verify-scale guest, retired = 27+6·seed_a)
  plus sha256-merkle-path at natural size, per-stage wall/RSS, OOM/timeout
  rails, projection via `scripts/scale-project.py`.

| tag | date | what it shows |
|---|---|---|
| audit-baseline, audit-baseline-v2 | 2026-10-19 | audit scheme (pre-C3, knowledge-error-1 engine): T=2^20 prove 0.73-0.77 s, ~1.4M cyc/s, 15.4 KiB proof, 1-2 ms verify, 169 MiB RSS |
| rc10-vm2-2e20 | 2026-10-19 | audit scheme re-check at the 2^20 flag (proof 2^T=20 real) |
| c3-rc14, c3-rc15 | 2026-10-20 | C3 engine at gate flag 4096/1048576 (guests halt early: T=2^5-2^8): prove 5-92 s, proofs 309-473 KiB, verify 0.26-0.32 s, RSS 0.3-3.4 GiB |
| c3-scale-20261020 | 2026-10-20 | paper-scale sweep, C3: T=2^12/2^14/2^16 VERIFIED (15.7/58.4/192.1 s, 260/281/341 cyc/s, 0.57/2.01/7.85 GiB); merkle natural 2^15 VERIFIED (145.0 s, 226 cyc/s, 6.70 GiB); 2^18 OOM-killed 899 s @15.43 GiB (died in pcs:batch); 2^20 OOM-killed 1512 s @15.08 GiB (prove_vs 90% of wall). Rate whale: vs:outer (Virtual Spartan outer loop), x2.8->x4.9->x5.2 per doubling, quadratic-in-T tendency. Honest gap vs paper Table 3 (6.4-8.7M cyc/s): ~4.5 orders of magnitude. |
| after-vsouter | 2026-10-20 | vs-outer fix re-sweep (same harness): T=2^12/14/16 VERIFIED at 9.2/27.9/98.7 s (was 15.7/58.4/192.1), proofs byte-count-identical (454236/486756/518980 B); merkle 2^15 123.5 s (was 145.0); vs:outer stage 0.353/1.216/4.482 s (was 6.2/17.4/84.9) = 18.9x at 2^16, x1.86-1.92 per TRUE doubling (was x1.68-2.21 accelerating) — now in line with the linear memory stages; RSS unchanged (peak 7.84 GiB at 2^16). Host noisier than the c3 sweep (shared machine). |
