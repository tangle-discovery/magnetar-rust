# MMEM — BinaryTwist / BinaryShout / BinaryRouter / output tape (design doc v1)

Owner: memory lead. Paper: `docs/sources/magnetar-2026-2423.txt` §4.4, §5.4.
Implementation: `crates/mmem` (self-contained until the sync swaps `mmem::dep`
for mfield/mpoly/msumcheck; every reduction below is property-tested with
round-trips and tamper rejection, including the M2 sweep at T = 2^8..2^12).

Field K = GF(2^128), char 2, packing basis β_j = e_j. Convention: a table over m
Boolean variables is LSB-first (index bit t = variable t); a sum-check binds
variable 0 first. `eq(x,y) = Π (1+x_h+y_h)`. Knowledge errors below are the
standard d·r/|K| terms (Σ rounds × max degree / |K|); |K| = 2^128.

## 0. Engine shape (all reductions)

Every reduction is one instance of `Σ_{b∈{0,1}^m} Σ_p Π_f f(b) = c` over
multilinear factors; a factor is a table over an explicit SUBSET of the instance
variables (blocks may be disjoint unions, e.g. a (u, j)-shaped source table
inside a (o, u, h, j) sum-check), an `eq(τ,·)` (verifier-computable at the end),
or a constant. Round messages are coefficient vectors of degree ≤ D_v round
polynomials (Lagrange interpolation over 0, 1, β_4, β_5, … — char 2 forbids
integer points). Output claims are per-table evaluation claims at the final
challenge point ρ*. The production msumcheck must keep: (a) joined/disjoint
factor windows (the stub expands a component to the full cube by duplication —
claim-preserving because eq sums to 1 over duplicated variables — this is a
memory optimization to retire, not a protocol difference), and (b) incremental
folding so prover cost stays O(2^m) total, not per round.

Claim typing (syncs to mpoly::VirtualClaim / PolyId): component claims →
`PolyId::OhComponent`, packed increments → `PolyId::IncPacked`, ROM columns →
`PolyId::Rom`, RAM0 → `PolyId::Ram0`, sources/lowbits/tape → `PolyId::Segment`.

## 1. Shared machinery

### 1.1 Address components (§4.4 "shared address representation")
K_mem = 2^a cells, T = 2^n cycles, d | a, w = a/d. Per address sequence the
prover commits to d bit-components `ra_i : {0,1}^w × {0,1}^n → B` (index = chunk
bits ‖ cycle bits). The full-address one-hot `ra(k,j) = Π_i ra_i(k^(i),j)` is
virtual. Committed size d·2^w·T bits per sequence.

### 1.2 Refined one-hotness ∆⋆ (per component) — `onehot.rs`
The naive collision polynomial collapses under the Frobenius refinement:
`∆⋆(j; r) = Â(r,j)^3 + C(r)·Â(r′,j)`, with
- `s_h = r_h²` (Frobenius: squaring is a GF(2)-linear automorphism of GF(2^128)
  fixing GF(2) — coordinate-wise, A(s,j) = A(r,j)² because
  (Σ_u eq(s,u)A(u,j))² = Σ_u eq(s,u)²A(u,j) and eq(s,u) = eq(r,u)²);
- `c_h = 1 + r_h + r_h²`, `r′_h = r_h³/c_h`, `C(r) = Π_h c_h`;
- the pointwise identity `eq(r,u)³ = C(r)·eq(r′,u)` for Boolean u (u_h=0 gives
  (1+r)³ = 1+r+r²+r³ = c_h + r³ = c_h(1+r′_h); u_h=1 gives r³ = c_h·r′_h).
c_h = 0 exactly at primitive cube roots of unity (roots of 1+x+x² live in
GF(4) ⊂ GF(2^128)); resample r then — probability ≤ 2w/|K| per attempt.
Sum-check (cycle vars only): `Σ_j eq(ρ,j)·[Â(r,·,j)³ + C·Â(r′,·,j)] = 0`.
**Rounds n, degree 4, outputs 2 claims** (Â at (r,ρ*) and (r′,ρ*)).
Error: (4n + 3w)/|K| (sumcheck + the SZ term of the fixed r).

### 1.3 Non-emptiness (Twist only) — `onehot.rs`
`Σ_{u,j} eq(ρ′,j)·ra_i(u,j) = 1`. **Rounds w+n, degree 2, one claim.**
Shout needs none: α0 does it. Error (w + 2n)/|K|.

### 1.4 Address virtualization V — `addr.rs`
Reduces a claim `êra(r_k, r_j) = c` on the full-address product to components:
`Σ_{k,j} eq(r_k,k)·eq(r_j,j)·Π_i ra_i(k^(i),j) = c`.
**Rounds a+n, degrees 2 (k-rounds) / d+1 (j-rounds), outputs d component
claims.** Error (2a + (d+1)n)/|K|. For d = 1 skip (the claim IS the component).
NOTE: in the wired protocol the Twist/Shout identity sum-checks below use the
components directly as factors, so V only runs when some producer emits a
full-address claim (e.g. an outside evaluation of êra).

### 1.5 Address-bit binding B — `addr.rs`
Pins a one-hot to the INDEX it must encode. Claims v_t = êraf_t(ρ) with
`raf_t(j) = Σ_k k_t·ra(k,j)`; batched with random γ ∈ K^a:
`Σ_{k,j} eq(ρ,j)·W_γ(k)·Π_i ra_i(k^(i),j) = Σ_t γ_t v_t`, W_γ(k) = Σ_t γ_t k_t
(verifier-evaluable closed form Σ_t γ_t ρ*_t).
**Rounds a+n, degree 2/d+2, outputs d component claims + the v_t values.**
Error (2a + (d+2)n)/|K|. Consumers: regs → the v_t go to Shout (ROM index
columns); RAM/tape → the v_t are claims on datapath-computed address columns
(virtual/direct segments from Spartan).

### 1.6 LT closed form — `dep::mle::lt_mle`
`LT̂(x,y) = Σ_i y_i(1−x_i)·Π_{k>i} eq(y_k,x_k)` (bits LSB-first, x bit i weight
2^i): O(n) verifier evaluation, tested against the naive table MLE. The
Val-reconstruction pre-fold uses `G(j′) := Σ_j eq(r_j,j)·LT(j′,j) = LT̂(j′-bits, r_j)`.

## 2. BinaryTwist (§4.4) — `twist.rs`

K cells × L = 64 bits, p reads + 1 write per cycle, increments
`Inc(·,j) = old ⊕ new` committed per cycle (64 bits).

**Value-dimension elimination (this implementation).** The claim's value point
r_o compresses the 64-bit dimension up front: with word weights
`w_o = eq(r_o, o)`, define `⟨r_o, v⟩ = Σ_o w_o·v_o`, the compressed history
`Vs(k,j) := ⟨r_o, Val(k,·,j)⟩` and compressed increments `IncW(j) := ⟨r_o, Inc(·,j)⟩`.
Both are multilinear on their remaining blocks, so no sum-check ever touches a
2^64-sized table and no per-bit rounds exist. The compressed-increment claims
are `PolyId::IncPacked` (the same coefficients w_o serve the PCS).

- **I2 (read selection, per read s):** claim `êrv_s(r_o,r_j) = c` (from Virtual
  Spartan). `Σ_{k,j} eq(r_j,j)·Π_i ra_s,i(k^(i),j)·Vs(k,j) = c`.
  Rounds a+n; degree d+1 (k) / d+2 (j). Outputs: d components + the Vs claim.
- **I3 (write value):** claim `êwv(r_o,r_j) = c`.
  `Σ_{k,j} eq(r_j,j)·Π_i wa_i(k^(i),j)·(Vw(k,j) + IncW(j)) = c` (two products).
  Same shape; outputs components + Vw claim (→ I1) + IncW claim (packed).
- **I1 (Val reconstruction):** claim `êVal(r_k,r_o,r_j) = v` (from I2/I3).
  `v + M̂0(r_k,r_o) = Σ_{k,j′} eq(r_k,k)·G(j′)·Π_i wa_i(k^(i),j′)·IncW′(j′)`.
  Rounds a+n; degree d+1 (k) / d+2 (j′). Outputs: components + IncW′ claim.
  The M̂0 side is verifier-evaluable per instance (below). The sum telescopes
  because Σ_j eq(r_j,j) = 1 makes the M̂0 term an exact constant.

Per-instance knowledge error (p reads): p·I2 + I3 + I1 + (p+1)·(B + N + ∆⋆) + V
≈ ((p+2)(a+n)·(d+2) + (p+1)(n(4) + 2(w+n)))/|K| — see SOUNDNESS rows 4–8.

### 2.1 Registers instance (director D2, v2.1)
K = 64 cells (a = 6), d = 1 (no virtualization), p = 2 reads + 1 write, L = 64.
Cell map: architectural x0..x31 = cells 0..31; tmp = cell 32 (microarchitectural
latch: every architectural write with rd = x0 stores into tmp; the circuit
forces architectural x0 reads to 0); cells 33..63 unused (stay 0 — enforced by
the R1CS never addressing them; reads/writes there would break the one-hot
binding to the datapath's 6-bit index). Register-shift blocks read tmp via
rs2 = 32 (sel_snap dropped — D2). M0 verifier-evaluable:
`M̂0(r_k,r_o) = eq(r_k, e_2)·⟨r_o, 0xfffff000⟩` (sp = x2; tmp and unused cells
start zero; `twist::m0_regs` over 6 address coordinates, closed form tested
against the table fold). Three sequences (rs1/rs2/rd); register-index claims
from B feed Shout as ROM-column value claims. Segment contract: `rs1v/rs2v/rdv`
hold the true selected values every cycle (R1CS binds them to the datapath on
executing cycles; non-write cycles write x0 ⇒ the write hits tmp ⇒ Inc = tmp's
XOR, which the s1 constraints own).

### 2.2 RAM instance
Word-addressed, a = a_ram (≤ 24 committed words; layout parameter, d divides a;
committed aux size d·2^{a/d}·T bits/sequence), p = 1, L = 64. At the wired
machine a = 27 the slice depth is DERIVED, not proposed: d = 9
(memwire.rs RAM_D; [representation stage 1, 2026-10-27, ruling
review/repr-stage1-signoff.md]) — the optimum of SS4.4's own d·K^{1/d}
formula among the divisors the paper admits (d | 27; d = 27 excluded by
§4.4 l.1052 — the ordinary address bits stay virtual): 9·2^3 = 72
bits/cycle/sequence vs the legacy d = 3's 3·2^9 = 1,536 (21x). M0 = committed RAM0:
the I1 M̂0 term is a prover-sent value that becomes a `PolyId::Ram0` PCS claim
against cm_RAM0, evaluated under the **zero-tail identity**
`M̂0_full(r) = (Π_{i≥w}(1−r_i))·Î(r_low)` (`twist::zero_tail_eval`, tested).
Segment contract: `ram_wv` holds the true post-write word every cycle;
`inc.ram` = 0 off stores is ENFORCED by the store router (Qst ≡ 0 off stores ⇒
Inc = 0 through the routing identity), so the R1CS need not constrain it.

### 2.3 Output tape instance (p = 0 adaptation) — `tape.rs`
Word-granular tape (a_t bits, 8-byte words), ONE write per cycle at
wa_j = λ_j >> 3, M0 = 0, increment = the ≤ 8 emitted bytes placed at lanes
[λ_j mod 8, +a1_j) (zero elsewhere). Because ECALL-3 appends, written byte
ranges are DISJOINT across cycles, so the memory obeys the XOR-telescope
`final_word(k) = Σ_j wa(k,j)·IncP(j)` (β-packing) and the whole instance is:
- **Final binding:** `Σ_{k,j} eq(r_k,k)·Π_i wa_i·IncP(j) = M̂_final(r_k)` where
  the verifier computes M̂_final itself by folding ceil(|out|/8) words under the
  zero-tail identity (`tape::final_memory_eval`). Rounds a_t+n, degree d+1.
  Outputs: components + the packed increment claim.
- **Placing:** pins IncP to the emitted `tape` segment bytes:
  `Σ_{k,j} w_τ(k)·eq(r_j,j)·pb(k,j) = Σ_k eq(τ,e_k)·incbyte_k(r_j)` with the
  placed-byte table pb(k,j) = emission byte k−off gated by (off,len,valid).
  Rounds 3+n, degree 2. Outputs: the pb claim (direct segment, PCS) —
  equivalently decomposed into byte/off/len/valid column claims.
- **B** pins the write address to the R1CS λ-derived address columns.
Soundness: append-only disjointness makes XOR = concatenation exactly, so
final-memory binding is exact (verifier evaluates M̂_final itself); knowledge
error has the same form as row 5 with p = 0 (SOUNDNESS row 6).

### 2.3 Output channel — RETIRED to the store Router + the OWT ([repr stage 2], 2026-10-28; ruling review/repr-stage2-signoff.md; derivation page 05)

The p=0 tape instance above is SUPERSEDED as the live spec — it remains
as the design reference for the zero-tail fold (which the OWT reuses).
The live construction: ECALL-3 emissions are byte-granular sub-word
STORES into the machine-reserved output window (word 2^26, 2^17 words =
1 MiB) of the RAM instance; the store Router (§4.2, widths 1..=8) places
the lanes [0, min(a+n, 8)) — from the word start, so a crossing hands its
overflow to the pending word H (row-local alu witness; the final residue
binds via the OWT's claimed H*); the OWT (mprove memstages_stages) binds
the window's final content to the public `out` at a random window point.
λ bookkeeping is row-local (λW): the OWT's position-exact fold subsumes
both the offset chain and the pending chain (the retired scan link's
duty included). SOUNDNESS row 6 DIES; the OWT + the widened row 10 are
the amendment (see the dated SOUNDNESS.md note).

### 2.4 State tape (director D1, ARCHITECTURE v2.1) — `tape.rs`
Replaces Remark-4 cross-instance chaining. CPU state (micro-PC, halted,
retired) is a SINGLE-CELL memory: inc.state is a committed aux segment (packed)
bound to the per-cycle transitions by s1 linear constraints (vm lead); the
memory argument contributes the ALL-CYCLES PREFIX-XOR FINAL BINDING:
`Σ_{j} ÎncState(j) = pack(final) + pack(M0)` with M0 public (entry micro-pc,
halted=0, retired=0) and the final state public (halted=1, retired=R ≤ N).
ONE sum-check over the cycle variables: n rounds, degree 1, a single packed
factor; output: the ÎncState claim at ρ* (PolyId::Packed). No address
components, no eq weighting. Per-cycle increment correctness is owned by the
s1 constraints; the binding owns the telescope (intermediate state flips
legitimately still telescope — tested and documented). Uniform SIMD instances;
x = input bytes only.
IMPLEMENTED (2026-10-20, referee finding 1 @ rc7): the telescope covers the
halted/retired bits (33 IncState unit claims at ρ*, claim `1 | R<<1`); the
pc half of M0 — pc = vk.entry_micro_pc at row 0, plus halted=0/retired=0 —
is bound by a_rom+33 EXACT verifier-folded unit claims on the STATE-IN
segment at the row-0 cycle point e_0 (c3.rs `assemble_claims`), with every
value computed by the verifier from the vk and folded into the MosaicPCS
batch (no error term). s1's state.bind_* (state_in = the row's own
pc/halted/retired segments) + the fetch/D3 chaining make this a binding on
the whole execution's start, closing the forged-entry class.

## 3. BinaryShout (§4.4) — `shout.rs`

Public read-only table Val : {0,1}^a → K^c (the ROM: decoded fields as columns;
index-bit columns exposed where bit-level claims are needed — rs1/rs2/rd,
selectors). Per (address sequence, claim cycle point rc): inputs are the
address-bit claims `êraf_t(rc) = v_t` and value claims `êrv_h(rc) = u_h`.
Verifier samples α0 ≠ 0, α ∈ K^a, γ ∈ K^c and both form
`Φ(k) = α0 + Σ_t α_t k_t + Σ_h γ_h Val_h(k)` (multilinear).
One sum-check proves the combined claim:
`α0 + Σ_t α_t v_t + Σ_h γ_h u_h = Σ_{k,j} eq(rc,j)·Π_i ra_i(k^(i),j)·Φ̂(k)`.
**Rounds a+n; degree d+1; outputs d component claims + the Φ̂ claim.** The Φ̂
claim decomposes as α0 + Σα_t ρ*_t (verifier) + Σγ_h·V̂al_h(ρ*_addr) — the c
ROM-column claims go to the PCS against cm_ROM. The α0 term forces
Σ_k êra(k,rc) = 1: with ∆⋆ the address has Hamming weight exactly one — NO
separate non-emptiness check. Error ((d+1)(a+n))/|K| per point-instance.
Wired instances: (i) fetch at rinst (pc bits + fetch fields); (ii) register
indices at the Twist-regs B points; (iii) shift selectors at the router point;
(iv) store-width selector at the store-router point.

### 3.1 Gated by-pc fetch resolution (director D3) — `shout.rs`
Same Shout shape, for JALR dynamic targets. Committed aux: one-hot components
over the ROM-row domain (a_rom bits), nonzero only on gated cycles. A GATE
factor (the ROM/circuit JALR-COMMIT class bit) multiplies the summand,
raising per-cycle-round degree by 1. Public ROM columns (K-valued packed):
pc_col (the row's pc value), idx (identity over the micro-pc index), and the
NEW is_block_head bit. The verifier samples α0 ≠ 0 and γ ∈ K³:
  Φ_g(k) = α0 + γ_pc·PcCol(k) + γ_idx·IdxCol(k) + γ_h·(1 + Head(k)).
One sum-check at cycle point rc proves
  Σ_{k,j} eq(rc,j)·G(j)·Π_i oh_i(k^(i),j)·Φ̂_g(k)
    = α0·Ĝ(rc) + γ_pc·Êffpc(rc) + γ_idx·Ñpc(rc),
with Ĝ the gate column MLE at rc (ROM/circuit claim) and Êffpc / Ñpc the
Virtual-Spartan claims on the circuit's computed target bits (eff-pc') and
state_out npc — both computed gated (zero off JALR-COMMIT by construction), so
G·pc_col(selected) = eff-pc' as columns and the identity is exact. On gated
cycles this enforces: selected weight exactly 1 (α0), pc_col(sel) = eff-pc',
idx(sel) = npc', and sel is a block head (the γ_h term's RHS is 0). Rounds
a_rom + n; degrees d+1 (address rounds) and d+2 (cycle rounds: eq + gate + d
components). Knowledge error: the Shout form with the gate's +1 degree:
((d+1)·a + (d+2)·n)/|K|. Outputs: d component claims, the Φ̂_g claim (α-part
verifier-evaluable; PcCol/IdxCol/Head → PCS claims against cm_ROM), and the
gate claim.

## 4. BinaryRouter (§5.4) — `router.rs`

`Y(o,j) = Σ_{u,h} X(u,j)·Q(h,j)·R(o,u,h)`, R public and sparse.

### 4.1 Shifts
X = 64 source bits + zero source (u ∈ [0,65), 7 vars); Y = `shift_out`;
Q = Qlo(h_lo ∈ {none,sll,srl,sra}) · Qhi(h_hi ∈ [0,64)) from the bytecode row
(register-amount shifts arrive pre-expanded — every routing static);
Rsh(o,u,h) = 1 iff h moves u to o (sll: o = u+m, low m outputs ← zero source;
srl: o = u−m, top m ← zero; sra: top m ← SIGN source u = 63; none: all zero —
Y ≡ 0 off shift cycles through Q ≡ 0, no R1CS involvement needed).
Sum-check over (o:6, h_lo:2, h_hi:6, u:7, j:n):
`Σ eq(r_o,o)·eq(r_j,j)·X·Qlo·Qhi·R̂sh = êY(r_o,r_j)`.
**Rounds 21+n; degree ≤ 4 (j-rounds: eq+X+Qlo+Qhi), 2 on block rounds.**
Outputs: X claim (PCS/Twist), Qlo/Qhi claims (→ Shout at ρ*_j), R̂sh
verifier-evaluated (sparse support, O(|support|) ≈ 2^14 muls at synthetic
sizes; the support table is cached OnceLock). Error ((17·2 + 4n))/|K|.

### 4.2 Sub-word stores
Output = the committed increment at the fresh verifier point (r_o, r_j) that
BinaryTwist-RAM emits (input = Twist output, PCS-checked). X = `store_copy`
(old word ‖ store source, u ∈ [0,128), 7 vars); Qst one-hot over widths
{SB,SH,SW,SD} (2 vars). Rst(o,u,h,a): inside lanes [a, a+bytes(h)) the
increment bit feeds from BOTH sources (sum over B = XOR); outside, zero:
`Rst(o,u,h,a) = [lane(o) ∈ [a,a+bytes)]·([u = o] + [u = 64 + (o−8a)])`.
**Offset binding:** the 3 low address bits enter as EXPLICIT sum-check
variables a ∈ {0,1}^3 with eq-binding factors Π_t (1 + a_t + LB_t(j)) where
LB_t are the lowbit column tables (`lowbits` direct segment) — at Boolean
points this is [a = a(j)], selecting the true routing. Equivalent to the
paper's composed-factor formulation (the composed version needs polynomial
composition in the engine; the explicit-a form is plain factors and produces
the lowbit claims directly: the eq-binding claim equals 1 + ρ*_a_t + LB_t(ρ*_j),
which the verifier checks given the LB_t PCS claims).
Sum-check over (h:2, u:7, a:3, j:n):
`Σ eq(r_j,j)·X·Qst·R̂c(h,u,a)·Π_t(1+LB_t(j)+a_t) = Inc(r_o,r_j)`
with `R̂c(h,u,a) = Σ_o w_o(r_o)·Rst(o,u,h,a)` public (verifier-computable in
O(|support|); the o-block is eq-compressed at the value point exactly like the
Twist identities). **Rounds 12+n; degrees: a-rounds 4, u/h-rounds 2, j-rounds
6 (eq + X + Q + 3 binding factors).** Outputs: X, Qst (→ Shout), R̂c (verifier
check against the public fold), 3 eq-binding claims (→ lowbits PCS).
Error (9·2 + 3·4 + 6n)/|K|.

## 5. Round-count / error ledger (fills SOUNDNESS rows 4–11)

At T = 2^20 (n = 20), regs a=5/d=1/p=2, RAM a=24/d=4/p=1, ROM a=16/d=4:
- Row 4 regs (a=6/d=1/p=2, D2): (p+2)·(a+n) = 3·26 = 78 rounds; max degree 3;
  error ≈ 78·3/|K| + one-hot/N/B terms ≈ 470/|K| (same order).
- Row 5 RAM: 3·(a+n) = 132 rounds; degree 6 (d=4 ⇒ d+2); error ≈ 800/|K|.
- Row 6 tape: final binding (a_t+n, deg d+1) + placing (3+n, deg 2) + B;
  error ≈ (d+1)(a_t+n) + small ≈ 200/|K| at a_t = 17, d = 2.
- Row 7 ∆⋆ (×(p+2) regs, ×2 RAM, ×1 tape + d components each): 4n per instance,
  error 4n + 3w per component.
- Row 8 V: only where full-address claims arise (RAM d>1): (2a + (d+1)n)/|K|.
- Rows 9–10 router: 21+n (deg 4) and 12+n (deg 6); errors above.
- Row 11 Shout: (d+1)(a+n) per point-instance, ~4 instances.
Total stays ≪ 2^120·|K|^{-1}; exact numbers in SOUNDNESS.md.

## 6. Sync / open contracts (questions to the director)

1. `inc.tape` binding: the architecture lists it as aux, but the placed-word
   value is derivable from the direct `tape` segment; the PLACING sum-check
   here keeps it aux with no R1CS change. Cheaper alternative: make inc.tape a
   direct placed-word column (drops the placing sum-check). Needs a layout
   decision before SYNC-2 freeze.
2. d parameters: RAM d is DERIVED at the wired machine — d = 9 at a = 27
   (§2.2, [representation stage 1]; the SS4.4 formula's near-optimum, no
   longer a proposal). Tape d = 2 and ROM d_rom remain layout proposals.
3. ROM column granularity: Shout's value claims need index/selector fields as
   BIT columns (rs1/rs2/rd bits, Qlo/Qhi, width one-hots); packed columns work
   elsewhere. Confirm in the ROM builder contract.
4. msumcheck: joined/disjoint factor windows + incremental folding (stub
   semantics in §0); mfield: frobenius + the pentanomial basis (stub matches).
