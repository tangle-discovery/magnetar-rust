stage | elapsed_s | cpu_s | rss_kib | work_units | threads | paper_model
--- | --- | --- | --- | --- | --- | ---
guest_exec | 0.095377 | 0.09 | 156072 | 732652 retired; 732653 virtual halt record; T=1048576 | 1 observed max; defaults/overrides unset | §6.1 end-to-end includes guest execution; CLI also preprocesses
build_vs | 12.658012 | 12.65 | 750696 | q=1048576; W=4096 bits/row; 144-byte StepRecord | 1 observed max; defaults/overrides unset | §5.1 shared witness; trace construction outside paper proving-only rate
prove_vs | 203.222309 | 1032.19 | 750684 | q=1048576 m=8192; nnz(bin)=15601 nnz(fld)=3398; two 33-round outer sums + one 13-round inner | 9 observed max; defaults/overrides unset | §4.2 O(q*nnz+q*m); §5.3 two outer/one inner; GF(2^256) here
twist_regs | 22.008810 | 44.78 | 1119092 | T=1048576 K=64 d=2 p=2 L=64; committed addresses=48*T bits; Inc=64*T bits | 9 observed max; defaults/overrides unset | §4.4 linear T; (p+1)*d*K^(1/d) address bits/cycle plus increments
twist_ram | 37.879339 | 104.92 | 1244096 | T=1048576 K=2^27 d=3 p=1 L=64; committed addresses=3072*T bits; Inc=64*T bits | 9 observed max; defaults/overrides unset | §4.4 linear T; component addressing avoids full K*T history
tape | 148.911868 | 659.43 | 3397456 | T=1048576; out=8 bytes; log_l2=3; EQM bit-sliced auxiliaries | 17 observed max; defaults/overrides unset | §4.4 linear T; implementation output-tape extension
scan | 10.553720 | 21.83 | 1625812 | T=1048576; one-cell tape link; 64-bit increments | 9 observed max; defaults/overrides unset | §4.4 linear T; implementation tape-scan extension
state | 1.432328 | 1.44 | 1455416 | T=1048576; 33-bit halted/retired telescope | 9 observed max; defaults/overrides unset | §5.1 public state binding; §5.3 Remark 4
shift | 10.498206 | 37.78 | 1524052 | T=1048576; 21+20 rounds, degree <=4; 64-bit word | 17 observed max; defaults/overrides unset | §5.4 one routing sum-check O(T) for fixed widths
store | 16.947083 | 16.94 | 2755592 | T=1048576; 12+20 rounds, degree <=6; 3 low address bits | 9 observed max; defaults/overrides unset | §5.4 one routing sum-check O(T) for fixed widths
shout | 47.537994 | 268.48 | 2671056 | T=1048576; K=64 ROM rows; full OHF=64*T bits, sparse support T | 17 observed max; defaults/overrides unset | §4.4 linear T; O(log T+log K) rounds
assemble | 0.012057 | 0.01 | 1778360 | 59 committed mosaic components; fixed linked claims | 9 observed max; defaults/overrides unset | §5.2 exact subcube lift, no per-component adapter sum-check
pcs:build_g | 20.990213 | 20.98 | 2602116 | G=8589934592 bits, packed=67108864 F128 elements; 59 components | 9 observed max; defaults/overrides unset | §5.2 disjoint aligned subcubes, one polynomial
pcs:pack | 0.000621 | 0.00 | 1660724 | packed G already built; no repack copy | 9 observed max; defaults/overrides unset | §4.3 128 witness bits per F128 element; §5.2
pcs:commit | 32.888640 | 229.30 | 6216264 | 67108864 packed F128 inputs; initial RS encoded logical elements=536870912; rho=1/8 | 25 observed max; defaults/overrides unset | §5.2 commit once to packed G; Ligerito instantiation §6
pcs:batch | 38.590669 | 131.94 | 3108200 | G Boolean cube=2^33; 33 degree-2 rounds; actual arithmetic count UNKNOWN | 17 observed max; defaults/overrides unset | §5.2 multi-point batching on G
pcs:ringswitch | 9.988575 | 70.22 | 2972956 | 128 bits per F128; packed table=2^26; exact arithmetic count UNKNOWN | 17 observed max; defaults/overrides unset | §5.2 ring-switch reduction to packed claim
pcs | 11.044196 | 52.65 | 2796216 | PCS opening: packed n=26; S=149 queries/level; schedule in census; exact RS op count UNKNOWN | 17 observed max; defaults/overrides unset | §5.2 one evaluation argument; §6 Ligerito
rom_open | 0.062349 | 0.07 | 1215208 | public ROM preprocessing commitment opening; geometry from key | 17 observed max; defaults/overrides unset | §4.4 public bytecode authenticated by preprocess key; implementation PCS opening
ram0_open | 0.006713 | 0.02 | 632160 | public initial-RAM preprocessing commitment opening; geometry from key | 12 observed max; defaults/overrides unset | §4.4 public M0; implementation PCS opening
serialize | 0.000342 | 0.00 | 632160 | one native proof framing; bytes in final manifest | 9 observed max; defaults/overrides unset | serialization overhead; no separate paper algebra cost
v_parse | 0.063167 | 0.06 | 631116 | native CLI internal self-verification; no guest replay | 9 observed max; defaults/overrides unset | implementation validation overhead; separate from paper proving-only rate
v_verify_vs | 0.005972 | 0.00 | 353880 | native CLI internal self-verification; no guest replay | 9 observed max; defaults/overrides unset | implementation validation overhead; separate from paper proving-only rate
v_twist_regs | 0.002200 | 0.01 | 353880 | native CLI internal self-verification; no guest replay | 9 observed max; defaults/overrides unset | implementation validation overhead; separate from paper proving-only rate
v_twist_ram | 0.001272 | 0.00 | 353880 | native CLI internal self-verification; no guest replay | 9 observed max; defaults/overrides unset | implementation validation overhead; separate from paper proving-only rate
v_tape | 0.001444 | 0.00 | 353888 | native CLI internal self-verification; no guest replay | 9 observed max; defaults/overrides unset | implementation validation overhead; separate from paper proving-only rate
v_scan | 0.000930 | 0.00 | 353888 | native CLI internal self-verification; no guest replay | 9 observed max; defaults/overrides unset | implementation validation overhead; separate from paper proving-only rate
v_state | 0.000199 | 0.00 | 353888 | native CLI internal self-verification; no guest replay | 9 observed max; defaults/overrides unset | implementation validation overhead; separate from paper proving-only rate
v_shift | 0.001503 | 0.00 | 353888 | native CLI internal self-verification; no guest replay | 9 observed max; defaults/overrides unset | implementation validation overhead; separate from paper proving-only rate
v_store | 0.000414 | 0.00 | 353888 | native CLI internal self-verification; no guest replay | 9 observed max; defaults/overrides unset | implementation validation overhead; separate from paper proving-only rate
v_shout | 0.000381 | 0.00 | 354144 | native CLI internal self-verification; no guest replay | 9 observed max; defaults/overrides unset | implementation validation overhead; separate from paper proving-only rate
v_assemble | 0.000193 | 0.00 | 354208 | native CLI internal self-verification; no guest replay | 9 observed max; defaults/overrides unset | implementation validation overhead; separate from paper proving-only rate
v_pcs_decode | 0.000422 | 0.00 | 354212 | native CLI internal self-verification; no guest replay | 9 observed max; defaults/overrides unset | implementation validation overhead; separate from paper proving-only rate
v_pcs | 0.018017 | 0.02 | 354212 | native CLI internal self-verification; no guest replay | 9 observed max; defaults/overrides unset | implementation validation overhead; separate from paper proving-only rate
v_rom_open | 0.002744 | 0.00 | 354212 | native CLI internal self-verification; no guest replay | 9 observed max; defaults/overrides unset | implementation validation overhead; separate from paper proving-only rate
v_ram0_open | 0.001682 | 0.01 | UNKNOWN | native CLI internal self-verification; no guest replay | UNKNOWN; defaults/overrides unset | implementation validation overhead; separate from paper proving-only rate
cli_tail | 0.032677 | 0.04 | UNKNOWN | remaining CLI emission and exit | UNKNOWN; defaults/overrides unset | CLI end-to-end overhead; not a sum-check
