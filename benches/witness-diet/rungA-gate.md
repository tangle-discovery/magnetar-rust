# DIET#1 rung-A gate evidence (gate beelink2-a8dfd3d832078f207f448e556e2a600d, sha 6b013af)

# build + workspace tests + selfcheck + fib prove/verify/tamper at cycles 4096
PASS build
PASS cargo test
PASS tests ok-lines=57 fail=0
PASS visa tightness pin          (alu_blocks_disjoint_and_tight at ALU_WIDTH=2161)
PASS layout total pin (4096)     (documented_total_for_reference_shape: total_cols 4096)
PASS prove e12
[c3-geom] log_t=8 w_vars=4096 total_cols=4096 a_rom=6 sizeof(StepRecord)=144
  -> w_vars 8192 -> 4096 (the diet halves the z width)
GDBG geom l=21 comps=58 sum_2^li=1884736 claims=313 g_bits=2MiB h=0GiB
     hist={6: 1, 8: 2, 9: 2, 10: 1, 11: 7, 12: 6, 13: 7, 14: 17, 15: 4, 16: 3, 17: 7, 18: 1}
  -> l = 21 = log_t(8) + 13 (was +14): the committed cube HALVED;
     sum_2^li = 1,884,736 = 7,362 bits/row-equiv at T=2^8 — EXACTLY the
     geom.py projection (7,362), instrument verified against the binary;
     comps=58, g_bits 2 MiB.
PASS preprocess; PASS verify accepts; PASS tamper rejects (flipped byte)
PASS selfcheck exit 0, zero FAIL lines (14/14 probes incl. rejection suite)
INFO proof_bytes=488860 (e12-scale)

# Two script-level FAILs in this run were the gate script's own log_t=12
# literal (the fib guest halts at log_t=8 under --cycles 4096); fixed
# log_t-agnostic in 61bcbf5. The pins in substance PASSED as shown above.
