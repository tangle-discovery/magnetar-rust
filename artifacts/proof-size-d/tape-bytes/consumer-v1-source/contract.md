---
kind: plan
---
# Exact publicIO event/table consumer — DESIGN v1

The producer owner can replace a large private routing construction with a public byte table only while retaining authenticated execution events and output prefix counters. This contract specifies the required relation and the final evaluation claims. It is source-bound DESIGN, ready for root/prover review. No new production prover, speed result, byte saving, security certificate or full ABI certification is claimed.

The actual VM diagnostic accepts 16 honest streams, rejects 240 malformed controls, and faults four invalid programs. This establishes host relation behavior. The proof reduction, its extractor and its integration still require review. Security target120, complete established0; c309bb08b9af and every required gap remain open. Root owns C3/NI/compiler/extractor; prover-rate owns implementation and counters; Ledger owns the composed error account; Bytes owns proof accounting.

## Source and compatibility

Production source is the materialized `017746a9ffdcb19e0018a2963940618de987879d` tree, retaining 3d17c0b and tape52c1519. VM digests are recorded individually. The diagnostic-only commits leave production files unchanged. The exact current interfaces are:

* `build_tape_tables(WitnessBits, tape_base, output, log_t) -> TapeTables`.
* `prove_tape(tt, tape_code, tape_alloc, tape_bits, Transcript) -> (TapeStageProof, Vec<(u32, Vec<F256>, F256)>)`.
* `verify_tape(log_t, log_l2, out_len, tape_code, tape_alloc, output, proof, Transcript) -> Vec<(u32, Vec<F256>, F256)>`.

They cover output only. Input is public through `Layout::public_input_poly` and `s1`'s `ecall.window`, `ecall.window0`, `ecall.zero`. The current ECIN intermediate is constrained even off read rows; a new read-masked virtual value is a changed relation, requiring a producer-owned CPU bind. An existing unmasked ECIN claim cannot silently become a read-masked claim.

`SegId::Tape` has code15, true width69, alloc128, byte columns0..63, length columns64..67 and valid column68. Remaining columns69..127 are zero. It is direct and pinned. D4 pairs PB8 and this committed Tape byte subcube. If Tape becomes virtual, D4 alone ceases to authenticate it; the new consumer must take the Virtual Spartan claim itself. Source-anchors.json retains exact functions/lines/digests; current-leaves.json extracts the literal `tape_sc_kinds` function and maps each Base occurrence.

No proposed publicIO production code is present in this materialization, and the publicIO Knowledge search returned no candidate. Three older page reads/searches returned pending receipts; they were not repeated. This contract does not imply their completion or producer agreement. Shared seam changes must be agreed through root/prover Knowledge before their source is edited.

## Fixed semantic interface

Public statement: program/key identity, input I of exactly32 bytes, output O of L bytes with 0<=L<=2^20, and the requested retired-instruction ceiling. These values, lengths and geometry are transcript-bound before reduction challenges. Execution has T=2^n virtual rows; retired instructions and virtual padding are distinct. The diagnostic requests65536 virtual rows and reports each actual retirement count; it is neither a 4096-cycle fit certificate nor a prove benchmark.

For each execution row t, use the same CPU witness W to identify `e1,e2,e3,e93` (ECALL kinds1,2,3,93), halted-before, a0[64], a1[64], and result[64]. All flags and bit columns are Boolean. The flags are derived from the authenticated instruction, a7 and state. They are mutually exclusive; invalid syscall kinds are rejected. Halted-before implies no event, no output and unchanged counters. Successful exit requires a0=0 and the existing state/retirement/final-halt relation. This contract preserves, rather than certifies, the rest of that execution relation and the separate RAM-address audit.

1. ECALL1 writes32 to a0 and generates no byte event.
2. ECALL2 returns eight logical little-endian lanes. At lane j in0..7 the value is I[a0+j] exactly when a0<32 and j<32-a0; otherwise zero. The offset is a full unsigned64-bit value. Repeated or backward input offsets are legitimate; no sequential input-consumption counter is imposed. Evaluate the range test before addition to avoid wrapping u64::MAX into the input table. ECALL2 leaves a1 and other registers unchanged.
3. ECALL3 requires the full a1 word in1..8. Its j-th active byte is the low byte j of pre-state a0; active means j<a1. The event offset is C_before[t], and public byte O[C_before[t]+j] must match. Inactive lanes are zero. C_after[t]=C_before[t]+a1 as an ordinary integer, without wrap. Other instructions have write length0 and C_after=C_before.
4. C_before[0]=0, C_before[t+1]=C_after[t] for t<T-1, C_after[T-1]=L. Counters use21 bits, covering the exact endpoint2^20; addition carries are constrained with carry-in0 and carry-out0. Bitness, nonnegative increments, no wrap and exact final L imply every prefix is at most L. A wrapping field sum is not an integer counter.
5. ECALL93 generates no byte event, requires a0=0 and halts. The final state must halt; padding cannot emit. No event is permitted before, between or after execution rows except the byte event that that row mandates.

The stream's canonical event fields are `(row, read, write, active, offset, length, bytes[8], bits[64], counter_before, counter_after)`. ECALL2 has length8, including zero-padded lanes, and offseta0; ECALL3 has lengtha1 and offsetC_before. Read/write/active flags are Boolean and match the CPU event. Every byte is in0..255 and agrees with eight Boolean bits; host integer casts are not range proofs. A production proof may omit redundant encodings, but must prove the same semantic predicates. Missing, duplicate or reordered *records* fail their execution-row binding. Input requests that the execution itself repeats or reorders remain valid.

## Necessary witness and public data

Necessary O(T) execution information consists of CPU decode/event flags; actual input offset/result and output source/length; the shared state/retirement/halt link; output counters and carry bits; read range flags; eight lane masks; and the lookup-address bits or an authenticated reduction defining them. Existing W columns may supply these roles. A new copy requires a W equality constraint. A host event list has no authority on its own.

The two public bit tables are P_in(q,b)=bit_b(I[q]), with address width5, and P_out(q,b)=bit_b(O[q]) for q<L and0 otherwise, with a=ceil(log2(max(1,L))). Both contain8*2^address_width bits; output padding is less than twice max(1,L). Lengths, byte range, table padding, small lane-index bits and fixed successor routing are verifier-computable. No commitment to public Q8 is necessary in this DESIGN; its final evaluation is computed from public bytes. Event masks, addresses and counters still depend on execution and cannot become public just because the byte table is public.

For direction d, M_d(t,j) is the active table-lookup mask. For input it is e2 AND high_zero(a0[5..63]) AND no carry-out from low5(a0)+j. The low5 sum supplies A_in; canonicalize A_in to0 where M_in=0. This handles offsets31/32/u64::MAX without a64-bit wrapping addition. For output M_out=e3 AND(j<a1); the bits of C_before+j supply A_out; canonicalize inactive addresses to0. Local constraints connect these quantities to the CPU and integer carries. Every active output address is <L. When L=0 there are no writes, the address width is0, and the public table is zero.

## Lookup reduction and factor positions

Let Y_in(t,j,b) be the read-gated result bit, zero off ECALL2. Let Y_out(t,j,b) be the emitted tape bit, zero for inactive lanes/rows. For either direction, on Boolean points:

```
Y_d(t,j,b) = M_d(t,j) * sum_q P_d(q,b) * product_{k=0}^{a_d-1}(1+q_k+A_d,k(t,j)).
```

Here + is field addition (XOR), and all variables are Boolean inside the defining sum. An empty product is1. Exactly one Boolean address q matches a Boolean address vector, so the sum selects the public byte. Range/mask constraints handle padded public slots and out-of-range input. No parity/count surrogate is used.

Given an evaluation claim y=Y_d(r_t,r_j,r_b), substitute its MLE sum and run sumcheck on the right-hand side times eq(r_t,t)eq(r_j,j)eq(r_b,b). The point order is **b[3], q[a], j[3], t[n]**, LSB-first. All factor evaluation points must use the listed positions in that order, not a guessed prefix:

| Factor | Positions in sumcheck point | Final discharge |
|---|---|---|
| eq_bit | b | recompute publicly |
| eq_lane | j | recompute publicly |
| eq_cycle | t | recompute publicly |
| M_d | t then j | common-G committed mask claim |
| P_d | q then b | public byte-table MLE at that exact point |
| match_k=1+q_k+A_d,k | t then j plus q_k | check affine final from A_d,k(r_t',r_j'); A claim to common G |

The coordinate degrees are **[2]*3, [2]*a, [a+2]*(n+3)**. Their sum is **6+2a+(a+2)(n+3)**. This is the sumcheck-only error numerator over2^256, conditional on a polynomial bound before independent full-field challenges. At n20,a3 it is127; at n20,a20 it is552; input n20,a5 costs177. This excludes batching, local-identity random tests, counter links, boundary tests, PCS and NI. Twenty executable schedule fixtures cover n12/16/20/22 and a0/3/5/8/20.

The affine factor is multilinear in its support, although it has a union of disjoint address and row/lane positions. It is **not** authenticated by marking it `FacKind::Derived`: current sc_verify returns only Base/Rom claims and independently checks Public finals. The prover owner must implement a closing check `match_final == 1+rho_qk+A_final` and emit the A claim, or retain a committed match table and an explicit pinning reduction. The latter preserves the old16*a*T bit family; it is not the8*a*T address-bit representation below. Either option preserves F256 claim values/points and the shared claim tuple. The root decides any C3 adapter.

For multiple incoming Y claims, independent coefficients are sampled after all claims are fixed, and the weighted kernels can be summed. A false independent linear batch costs at most1/2^256, provided the leaf witnesses were bound before that challenge. Powers of a single coefficient instead cost the corresponding degree and must be priced separately. No uncommitted polynomial may be chosen after the challenge.

Before row/lane variables bind, q Boolean support selects one address per active (t,j). A sparse contraction can sum q rounds without allocating T*8*2^a*8 F256 entries: partially fold the O(IO) public table, keep Boolean high-address support, and stream active rows/lanes. After q binds, the remaining factors live on O(T) row/lane domains. Exact pair-closed support is required at non-Boolean round values; endpoint sparsity alone is insufficient. This is an implementation route, not a proved runtime bound or measured improvement. The owner must differential-check complete round polynomials against a dense small cube, including mixed-zero pairs.

## Other reductions and every returned claim

Local bit/range/mask/addition/CPU equality constraints may be unrolled across the fixed eight lanes and fixed ABI bit widths, then independently linearly batched after commitment. Each residual has degree at most2 in Boolean row witness columns; its eq-weighted sumcheck over t has degree at most3 per coordinate. Pricing the batch by1, the random cycle weighting by n and the sumcheck by3n gives a conservative **(4n+1)/2^256** local block, conditional on all declared constraints actually being implemented and bound. Different batching schedules or additional virtualizations require a new count.

For each21-bit counter pair, the successor relation is:

```
sum_{t,t'} eq(tau,t) * Next(t,t') *
  sum_k gamma_k * (C_before,k(t') + C_after,k(t)) = 0,
Next(t,t') = [t<T-1 AND t'=t+1].
```

An explicit public MLE is `Next(x,y)=sum_{h=0..n-1}(1+x_h)y_h * product_{i<h}x_i(1+y_i) * product_{i>h}((1+x_i)(1+y_i)+x_i*y_i)`. Here h is the first zero bit of the predecessor. It is multilinear separately in every x/y coordinate, excludes the all-ones predecessor, and is evaluable with prefix/suffix products in O(n) field operations. Thus the stated factor supports do not conceal an exponentially sized public successor table.

Next is a public MLE over t,t'; it excludes wrap and the final row. With order t'[n],t[n], coordinate degrees are2 then3, giving5n/2^256 for this sumcheck. Its21-value independent batch and random weighting add1+n over2^256 if implemented that way. The final leaves are21 C_before evaluations at t' and21 C_after evaluations at t, each at a Boolean bit-selector coordinate. Next and eq are publicly evaluated. Initial and final boundaries can be42 exact Boolean-point claims (21 initial zeros,21 final length bits), adding no random test. A single random bit-coordinate boundary test is an alternative with its own error; it is not silently free.

Returned leaf families for this DESIGN are exhaustive:

* Each lookup invocation: one M_d evaluation and a_d A_d,k evaluations; P_d and eq factors are public evaluations, and every affine match final is explicitly rebuilt. Its incoming Y claim is consumed.
* Each local-constraint block: every distinct W/aux occurrence evaluated in its closing expression is forwarded with component name, exact coordinate permutation and value. No `Derived` final is accepted without its defining check. The list depends on the producer's actual local-constraint implementation and is presently DESIGN, not a certified numeric production count.
* Counter successor:21 before leaves and21 after leaves. Counter boundaries:21+21 Boolean-point leaves. Counter no-wrap/carry/length/range leaves are also part of the local block.
* CPU flags, input offset/result, write source/length and halted state terminate either at existing direct W segments or their already-owned register/state/bytecode consumer. A virtual forwarding edge remains open until that consumer returns its authenticated leaf claims.
* Full Tape claim: first decompose its128-column MLE exactly. If column point is `(r_b[3],r_j[3],c6)` and cycle point r_t, then `vTape=(1+c6)*Y_out(r_t,r_j,r_b)+c6*(sum_{i=0..3}eq(r_b||r_j,i)*len_i(r_t)+eq(r_b||r_j,4)*write_flag(r_t))`. The length and flag evaluations must be separately discharged; all other upper-half/padding slots are zero. Consuming only64 byte columns leaves the full69-bit virtual claim open.

The complete semantic registry needed by the local block is: CPU event-kind/class/halted bits; a7[64], a0[64], a1[64], result[64]; write_len[4] and eight decoded active-length lanes; input high-offset-zero chain; C_before[21], C_after[21] and22 counter carry bits; for each of eight lanes, five input-sum bits plus six input-addition carry bits,21 output-sum bits plus22 output-addition carry bits, M_in/M_out and masked A_in/A_out bits; and any multiplication/decode intermediates introduced to keep these equations quadratic. Inactive output Y bits and non-read-gated Y_in bits are pinned to0. The CPU's existing direct aliases can satisfy registry entries. Otherwise the producer must allocate them in G or provide another explicit reduction. For an unrolled local sumcheck, every bit's closing claim is at the same final cycle point with its lane/bit selectors fixed to the corresponding Boolean values. This enumerates the required semantic leaves without inventing numeric component IDs or pretending that unimplemented R1CS temporaries are already authenticated. The actual producer registry and full local count are required at implementation review.

Committed leaves all lift through their deterministic disjoint G subcube suffix, using the same pre-challenge commitment, then join existing Mosaic batching/ring switching and the common PCS argument. Public leaves are independently evaluated by the verifier. Existing separate ROM/RAM0 arguments, terminal/extractor and NI premises are root-owned and remain open; this proposal does not close literal-one-total-PCS or full-system knowledge soundness.

## Bytes geometry and exact scope

Prospective names below allocate **no numeric codes**. The producer/Bytes owners must agree actual registry IDs before implementation. In local table indices cycle t is lowest, then lane j, then the selector; commitment points use that same order. W segments currently use columns before cycles and require explicit permutations.

| Prospective family | Local bit coordinates | Logical bit count | Discharge |
|---|---|---:|---|
| publicio.mask.in/out | t[n],j[3] |8T each | common G |
| publicio.addr.in | t[n],j[3],k[3] |64T, including3 zero selector slots | common G;5 meaningful address slices |
| publicio.addr.out | t[n],j[3],k[ceil(log2(max(1,a)))] |8T*nextpow2(max(1,a)), with zero padding | common G; a meaningful slices |
| publicio.counter.before/after | t[n],k[5] |32T each,11 padding bits each | common G |
| publicio.counter.carry | t[n],k[5] |32T per allocated carry family | common G + local checks |
| publicio.bytes.in/out | t[n],j[3],b[3] |64T each if materialized | virtual consumer; avoid duplicate copy unless needed |
| publicio.table.in/out | q[a_d],b[3] |8*2^a_d each | public MLE, no G allocation |

Address-slice aliases have n+3 variables and fix k to its Boolean selector; mask leaves have n+3 variables; counter bit aliases have n variables and fix k; packed counter components have n+5 variables. Counter/addr padding must be zero and pinned by the witness layout/local constraints. All dimensions derive from public T,L; metadata cannot choose a smaller truncating width.

The existing output tape aux allocation is exactly **(592+16a)T+8*2^a bits**, excluding the128T direct Tape segment, the scan twist and other CPU columns. This follows by summing all ten base components and a EQM components from tape_component_lens. At n20,a3 it is671,088,704 bits=83,886,088 bytes, plus16,777,216 bytes for direct Tape. These are logical bit-table bytes, not RSS, proof bytes or saved bytes. The new design has additional input masks/addresses/CPU binds; no total before/after saving is asserted. Bytes must count padding, all carries, flags, forwarded leaves, wire framing, PCS and honest/rejection gates on the implemented version.

## Executed diagnostic and limits

Replay uses actual unchanged mvm ELF loader/decoder/expansion/micro-executor, with the plain instruction interpreter as an independent execution path. The adapter captures ECALL pre-registers, actual result/tape bytes, row index and output lengths. Python independently validates events against those trusted diagnostic execution rows and the public table; production must authenticate those rows instead of trusting this adapter. Exact source/compiler/binary/ELF/seed/argv/hardware and retirement counts are in receipt.json. Seed is00..1f. All15 delivered guests and one generated edge guest halt in65536 virtual rows; this padded request is never reported as retired instructions. Keccak/Merkle strict4096 fit remains outside this result.

Per honest stream,15 malformed controls reject: missing, duplicate, reordered, changed byte, changed byte with consistent bit packing, changed direction, changed length, changed offset, non-Boolean flag, non-Boolean byte bit, byte256, forged prefix counter, extra post-halt event, forged final counter, changed public length. Thus16*15=240 controls reject. Four additional generated ELF controls fault on write length0, write length9, syscall4 and nonzero exit. Edge reads use offsets0,24,31,32,33,u64::MAX,8,0; writes cover lengths1..8. Honest event totals are68 reads,109 writes,177 events; the edge's valid input lanes total33, demonstrating permitted rereads. No security bits are inferred from these finite controls.

Outside pass line: honest consumer acceptance + every malformed event control rejected + every leaf has an explicit commitment or public-evaluation discharge. The host diagnostic meets the first two parts on the stated cases. This design names all leaf families and exposes the missing affine/caller/local production checks; the full production pass line remains **OPEN** until those checks are implemented, source-bound and independently replayed. Root's tape416.35CPU seconds/e20/publicIO40B and paper whole1.591512 remain attributed root numbers; this worker supplies no new timing normalization or speed claim.
