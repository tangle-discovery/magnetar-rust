---
kind: sources
---
# Paper cost model and measurement scope

Compare algorithms and work geometry before comparing rates. The mounted paper publishes whole-proof rates, not CPU milliseconds or RSS for these implementation stages. A per-stage paper stopwatch comparison is therefore UNKNOWN. This diagnostic preserves the gap between the paper construction and the current implementation.

Source: Setty, Magnetar, ePrint 2026/2423, revised 2026-10-15, mounted at inputs/sources/magnetar-2026-2423.txt, SHA256 96825dd7fd017cdd318bc16cf2d162020ab4cee288f03e9ed7a859c1b369be07. [Public paper](https://eprint.iacr.org/2026/2423). The work below is obtained from the exact-source [trace probe](e20/trace-work.txt.md), not from an extrapolated paper implementation.

|Measured stage|Repaired bound work|Corresponding paper algorithm and cost structure|
|---|---|---|
|guest_exec|732,652 retired RV64I instructions, 1,048,576 micro rows, 315,924 halted rows|Section 6.1 excludes guest execution and trace construction from proving time; end-to-end includes them. The first arrival interval also includes CLI preprocessing.|
|build_vs|4,096 witness columns and T=2^20; 4,294,967,296 logical witness bits|Section 5.1 uses two SIMD R1CS relations sharing one bit-valued witness. Section 5.3 discharges uncommitted virtual segments through consumers. Current required virtual-discharge gap stays open.|
|prepare_pcs|59 components; 7,281,311,808 component bits; 2^33 packed bits, or 2^26 F128 slots|Sections 4.3 and 5.2 pack 128 bits per field element and place committed direct/auxiliary polynomials on disjoint subcubes. One commitment precedes challenges. Logical bit counts are geometry, not arithmetic operation counts.|
|prove_vs|Binary matrix nonzeros A/B/C=7,454/7,336/811; field relation=68/3,138/192; log_q=20, log_m=13|Construction 2 has two outer sumchecks sharing the SIMD point, six terminal claims batched into one inner reduction, then one claim per segment. Printed nested timing deltas have distinct clocks.|
|twist_regs|T rows, two reads and one write, 32-register domain|Section 4.4 BinaryTwist: address one-hot components and read/write increments; linear prover work in T at fixed widths, logarithmic round count.|
|twist_ram|T rows, one read and one write, 27 address bits in the implementation|Section 4.4 BinaryTwist for mutable data memory. Active-field and composition premises remain required.|
|tape|T rows, 32 public-input bytes, 8 public-output bytes|Public I/O consistency. The paper supplies no separate tape stopwatch; current implementation adds an explicit reduction. Tape F256 repair is part of the frozen inherited source.|
|scan|T rows, one-cell scan link|Explicit I/O memory consistency in this implementation; no separate paper timing row.|
|state|T rows, entry/final state and adjacent-state argument|Section 5.1 and Remark 4 bind state across SIMD instances with the next multilinear extension and one additional sumcheck.|
|shift|T rows with fixed word/selector dimensions|Section 5.4 BinaryRouter reduces output routing to input/selector evaluations using a public sparse routing structure. It sends no new commitment and has O(log T) rounds at fixed widths.|
|store|T rows, four implemented store-width routes|Section 5.4 BinaryRouter also carries low byte-offset evaluations for subword stores.|
|shout|T rows; ROM address dimension 6|Section 4.4 BinaryShout proves public-table lookups and the one-hotness refinement. Current consumer/extraction composition remains conditional.|
|assemble|Ten protocol sections plus exact-request section|Section 5.2 lifts each committed component claim for free, batches claims with degree-two sumcheck, then ring-switches.|
|pcs|2^26 F128 packed slots; dimensions [(20,6),(16,4),(12,4)], S149, rho1/8|Section 5.2 ends with one Ligerito evaluation argument. Active source additionally has separate ROM/RAM0 arguments; the literal total-one gap remains open.|
|rom_open / ram0_open|Preprocessed ROM and initial-memory tables|Separate current key-table evaluation arguments, disclosed rather than priced as paper per-stage milliseconds.|
|serialize|Actual proof bytes, counted on completion|Canonical current encoding. The marker covers Mosaic serialization; other section encoding, outer framing and file writes occur later.|
|cli_tail_selfverify_io|Remaining section encoding, CLI framing, prover self-verification and file writes|Outside an exact internal proof-generation stopwatch. A separate verifier invocation is measured separately.|

The authoritative work receipt includes every component dimension. Total field multiplications, exact stage peaks and a paper-equivalent setup/proving boundary remain UNKNOWN. The stage table reports marker-arrival windows and sampled process CPU/RSS, not instrumented operation totals.

Section 6.1 runs one prover on 12 M4 Max performance cores with 128 GiB, median of three after one warmup, at 120-bit parameters. Table 3 defines rate as trace length divided by proving time. Its Fibonacci row is 7.54 million cycles/s at 2^20 and 8.73 million at 2^22; the commission primary target is 7.2 million at 2^22. Table 2 reports largest workload proof/verifier values of 599 KiB/13 ms and about 6 GiB peak RSS at 2^22. Table 8 optimized rates apply only to those separately published optimized experiments. Our single EPYC diagnostic has different occupancy, program calibration, scope, hardware and unclosed soundness premises. No hardware normalization or measured implementation speedup follows.

Historical diagnosis is separately retained: rc3 commit 112c26573e242ca91f60ab1f885e1ca956c6faac has opt-level=3, thin LTO and four codegen units in Cargo.toml. The 1.92x-per-doubling and roughly 1000x readings remain historical until a matched workload ladder and comparator are reproduced. Dispute c309bb08b9af is open: 2^14 to 2^16 spans two doublings. Current 2^22 measurements remain UNKNOWN.

Repaired diagnostic update: the G-opening uses three levels and discloses a 131072-byte terminal vector. Root-domain is magnetar-m3-c3-requested-cycles-tape-f256-terminal-v4. The independent wire ledger records actual bytes and terminal mutations. The baseline and repaired runs have different native host/Sandbox identities despite equal quotas; all timing comparisons retain that limitation. No baseline proof was repeated.
