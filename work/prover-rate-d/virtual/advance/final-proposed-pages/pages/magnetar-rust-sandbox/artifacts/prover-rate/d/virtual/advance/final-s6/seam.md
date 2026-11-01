---
kind: evidence
---
# Root integration seam: exact direct subcubes

Review the three new consumers and the proposed patches before production activation. The checked lower scenario covers Pc, RamWa and Rdv in addition to RamWv and both state segments. It omits the other C3 stages and keeps their virtual value commitments. It is a partial reduction test, not a complete zkVM proof.

`Projection::verify` seals the exact specification, input PolyId, full F256 point and scalar, and every direct output. `ReductionReceipt::projection_residuals()` returns each output with its verifier-owned `Segment{id,log_len,suffix,padding:false}`. `ConsumerPlan::new` requires the whole output subcube and exact Direct source/gate subcubes. Equal-width source splits retain different suffixes; a repeated output code is refused.

ALU SUM[3..30] lies inside ALU+128..384. ALU OUT[0..64] lies inside ALU+1408..1664. Both are 256-column subcubes in the current source geometry. A `(PolyId::Segment(Alu), point length)` tuple cannot distinguish them. The old first-match PCS stage adapter must not consume these leaves. The proposed registry refuses passing projection receipts through its legacy residual converter.

The diagnostic `root-pcs-exact-residual.patch` adds a high-bit component label interpreted only by the source-derived isolated adapter. Its index and point length are checked; legacy ambiguous labels reject. Labels come from sealed targets and `marith::Layout::seg_subcubes()`, never from proof bytes. This patch is an executable seam demonstration, not a replacement for the live PCS actor's totalPCS adapter. Production `pcs.rs`, `evalarg.rs`, terminal codec/parameters and C3 remain unchanged.

For the maintained `Statement{label,params,root,point,value}` seam, use:

- `label`: exact component index together with segment code, local column width and absolute column suffix; derive from the sealed receipt and trusted layout.
- `params`: actual lower bit-G dimension, packed dimension, packing7, query149/rate1/8, basis and dimension schedule. The native sidecar supplies these fields from source and binds them before VS challenges.
- `root`: the already-bound packed-G root; no second commitment to a virtual output or selected table.
- `point`: transpose the consumer's [cycle,local column] point to [local column,cycle], then append the actual Mosaic component suffix in the high coordinates.
- `value`: the entire canonical F256 scalar, including its high half.

These statements name the bit polynomial G. They require the existing Mosaic batching and ring-switching reductions before a Ligerito evaluation on the packed polynomial. They are not direct packed-polynomial evaluations at the same bit point. Native `proof.bin.residual-statements.json` records all14 statements, and existing PCS authenticates them under the bound root. Changing each scalar rejects; all5 new explicit-component labels and points also reject.

`root-c3-projection-registry.patch` supplies complete verifier-owned routes with unresolved virtuals Pending. It passes `git apply --check` on this checkout and its functions compile through the native driver. Root must separately decide production ordering/codecs, migrate every old stage claim to these exact residuals, require all consumers to close, and remove the zero slots using source-derived PCS geometry. It must coordinate the same identities with live PCS actor s0:s5. No partial activation is proposed as a full repair.

Remaining full-plan failure: MissingConsumer(1), Fetch. Rs1v, Rs2v, RamR and ShiftOut also remain Pending. The apparent shortcut ShiftOut=ALU.OUT fails on RSEL cycles where its selector is zero: micro.rs still computes the shifted candidate while OUT keeps the unshifted input. Rs1v's ALU-A projection is an unassessed alternative: AUIPC replaces A by public PC, and proving canonical zero there plus a complement selector needs a separately checked specification. Neither route is registered as completed.

Address scope needs continued review: this exact RamWa consumer reproduces the current30-bit byte-address witness and its allocated zeros. `memwire.rs` currently uses RAM_A27 word-index bits. The guest ABI permits32-bit data addresses. This work does not establish coverage of the two higher address bits or settle the existing required RAM semantics/consistency gap; audit that boundary in the memory lane before making a full RV64I claim.
