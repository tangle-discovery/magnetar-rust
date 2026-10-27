# Records

| Record | Date | Bar metrics vs paper / anchor | Run |
| --- | --- | --- | --- |
| [record/2026-10-26-magnetar-rust-20261022a-rc4](https://github.com/tangle-discovery/magnetar-rust/releases/tag/record/2026-10-26-magnetar-rust-20261022a-rc4) | 2026-10-26 | rate_cps=1104 cycles/s at 262144 cycles; paper {"min":7200000,"max":8700000}; proof_bytes=844208 B at 262144 cycles; paper {"approx":613376}; verify_ms=46.46 ms at 262144 cycles; paper {"min":11,"max":13}; rss_kib=6635724 KiB at 262144 cycles; paper {"approx":6291456}; verify-time growth (2^12→2^20)=1.881151x (frozen cap 8x) | [magnetar-rust-20261022a](https://drew-gtr-pro.taild10bfc.ts.net:8770/run/magnetar-rust-20261022a) |

The current record is a raw frozen-v7 pass, independently uncalibrated for guests, hidden execution, keys and workloads; it is not scientific SOLVED. The bar reads the largest measured ladder rung (2^18). The separate 2^20 verify-time probe measured 807.424 s proving, 986520 proof bytes and 65.37 ms verification, with RSS unknown; its ladder rung timed out. No matched-hardware causal speedup is claimed.
| [record/2026-10-27-magnetar-rust-20261022a-rc14](https://github.com/tangle-discovery/magnetar-rust/releases/tag/record/2026-10-27-magnetar-rust-20261022a-rc14) | 2026-10-27 | rate_cps=2552 cycles/s; paper {"min":7200000,"max":8700000}; proof_bytes=777476 B; paper {"approx":613376}; verify_ms=38.9 ms; paper {"min":11,"max":13}; rss_kib=2614184 KiB; paper {"approx":6291456} | [magnetar-rust-20261022a](https://drew-gtr-pro.taild10bfc.ts.net:8770/run/magnetar-rust-20261022a) |
