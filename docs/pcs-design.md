# MosaicPCS / Ligerito design (pcs-lead working spec, v1)

Authoritative for crate `mpcs` until superseded. Derived from `docs/sources/Ligerito.jl/`
(tie-breaker) and `docs/sources/binius-pcs-2024-504.txt` (ring switching), cross-checked
identity-by-identity. The Ligerito paper text in `docs/sources/ligerito-2025-1187.txt` is
byte-mangled and unreadable; the Julia reference governs. Conventions from
`docs/core-contracts.md`: K = GF(2^128) via mfield, evaluation tables LSB-first
(variable 0 = LSB of index), binding `t'[i] = t[2i]*(1-r) + t[2i+1]*r`, mhash Merkle
(leaf = SHA-256(0x00||u64be(idx)||value), node = SHA-256(0x01||l||r), duplicate-last
when odd) and `Transcript` FS challenges.

Notation: for x,y in K, `+` is XOR; eq(r,x) = prod_j (1 + r_j + x_j) over Boolean x.

## 1. Tower basis for RS domains (mpcs::tower)

The packing basis beta_j = x^j (mfield contract) is NOT Frobenius-stable, but the
additive FFT needs a subspace basis with sigma(V_k) = V_k. Build a second, tower basis
tau_0..tau_127 with V_k = span(tau_0..tau_{k-1}), Frobenius-stable, chosen by
deterministic Artin–Schreier search at first use (OnceLock):

- tau_0 = 1; V_1 = {0,1}.
- For k >= 1: pick the first e in V_k (enumerated in V_k-index order) such that the
  equation X^2 + X = e has a solution tau_k outside V_k; store tau_k. Then
  tau_i^2 = tau_i + e_i with e_i in V_i, hence sigma(V_k) ⊆ V_k; dimensions force
  equality. The stored (e_i, tau_i) fully determine squaring on V_128 = K.

Domain of size 2^k: D_k = V_k with index j <-> sum_i bit_i(j) tau_i (bit 0 = tau_0).
Subspace vanishing polynomial g_k(X) = prod_{v in V_k} (X + v) computed recursively:
g_0(X) = X; g_{k+1}(X) = g_k(X) * g_k(X + tau_k).

## 2. Additive FFT (mpcs::rs)

Forward (`fft_eval`): evaluations of P (coefficients, deg < 2^m required only
deg < 2^out_k) over D_out, using Gao–Mateer over the stable basis:
P(X) = Q(X^2) + X*R(X^2) (taylor split by monomial parity); since v^2 in V_k for
v in V_k, recurse on the SAME domain, reindexing by the Frobenius permutation
pi_k[j] = index of (point j)^2. Cost O(2^out_k * out_k). The permutation table is
built once per k (OnceLock), O(2^k * k) time, shared by all users.

Interpolation (`fft_interp`): transposed algorithm — reverse the linear circuit of
`fft_eval`: push the evaluation vector back through the pointwise multiply-adds
(transpose: multiply-by-conjugate index / accumulate), then interleave the taylor
split. Must be validated against naive Lagrange interpolation on D_k for k <= 12.
If the transposed form proves too subtle, fallback (correct, O(2^k k^2)):
divide & conquer interp on shifted halves; acceptable for M1 sizes.

RS encode (rate 1/4): message M in K^{2^mu} as VALUES over D_mu; codeword =
evaluations of interp(M) over D_{mu+2}. `rs_extend(vals_mu) -> vals_{mu+2}` =
fft_eval(fft_interp(vals), mu+2). Linearity: test against naive per-point Lagrange.

Lagrange weights: for b in D_mu, L_b(x) = g_mu(x) / ((x + b) * W_mu) for x not in D_mu,
where W_mu = prod_{v in V_mu, v != 0} v (single constant: the multiset
{b + v : v != b} = V_mu \ {0}). For x in D_mu: L_b(x) = [x == b]. W_mu computed
recursively alongside g_mu. `lagrange_row(x, out_k) -> Vec<K>` returns the full row
(L_b(x))_b using batch inversion (one inversion per call); used by prover (induced
basis polys) and verifier (final checks).

## 3. Ligerito commitment (mpcs::commit)

Parameters `LigeritoParams { dims: Vec<(u32 mu_i, u32 nu_i)>, queries: usize }` with
constraints: mu_{i+1} + nu_{i+1} = mu_i for i >= 1; mu_0 + nu_0 = N (log2 table len);
nu_0 = first-fold width (columns of the top matrix). inv_rate = 4 fixed.

Matrix layout (level i, table T of length 2^{mu_i + nu_i} — only the top level uses
nu_0; deeper levels commit the FOLDED vector of length 2^{mu_{i-1}} re-chopped):
row-major split with the COLUMN part on the LOW bits (LSB-first convention):
entry (row, col) = T[row * 2^{nu} + col]; rows enumerate the HIGH mu bits.
Merkle leaves: the 4*2^{mu} codeword rows, row q = the K-elements
(E[col=0][q], ..., E[col=2^{nu}-1][q]) serialized 16B LE each (value bytes for
merkle_leaf). Tree per mhash (duplicate-last). Commitment = root of level 0 only.
Deeper-level roots are produced during open and absorbed into the transcript.

Commit: build T's top matrix, rs_extend each column (parallel over columns in fixed
chunk order, deterministic), build leaf hashes (parallel), merkle_root.

## 4. Evaluation argument (mpcs::evalarg) — the partial sum-check

Statement: cm = Commit(T) for a table T of 2^N K-elements (MLE over N vars,
LSB-first), claim MLE(T)(r) = v. All challenges via one mhash Transcript threaded
by the caller (the statement (cm, r, v) is absorbed by the CALLER before entering,
dom tag PCS_CM for the root if not already absorbed).

Protocol (this fixes the transcript order exactly):

Level 0:
  P: V1 = T bound at r[0..nu0)   (the claim point's LOW coordinates — NOT FS challenges;
     this binds the evaluation claim natively; see soundness note below).
     cm1 = Commit(chop(V1, (mu1, nu1))); absorb root1 (dom PCS_CM).
  V: queries Q0: `queries` distinct indices in [0, 4*2^{mu0}) via challenge_u32
     rejection sampling (dom PCS_QUERY), sorted ascending.
  P: open rows of E0 at Q0 (row bytes + Merkle paths); absorb rows (dom PCS_ROWS).
  V: alpha <- challenge_field (dom PCS_ALPHA); lambda <- challenge_field (dom PCS_LAMBDA).
  Define (verifier computes from opened rows; prover uses its tables):
     enforced0 = sum_{t} alpha^t * <row_{Q0[t]}, eq(r[0..nu0), .)>   (inner product over
                                                                  the 2^{nu0} columns)
     g1(b) = lambda * eq(r[nu0..N), b) + sum_t alpha^t * L_{x_{Q0[t]}}(b),  b in {0,1}^{mu0}
     claim C1 = lambda * v + enforced0
  Sum-check (degree 2, mu0 rounds total): prove sum_{b in {0,1}^{mu0}} V1(b) * g1(b) = C1.
  Identity check (test): sum_b V1(b) L_x(b) = rs_extend(V1)[x] = the folded opened row;
  sum_b V1(b) eq(rhi,b) = MLE(T)(r) = v.

Levels i = 1..R (R = dims.len() - 1): let k_i = nu_i (the column width of cm_i's chop).
  For j in 0..k_i: prover sends round polynomial (3 coefficients: values at X=0,1,2 of
  the univariate round sum), absorb (dom PCS_ROUND); challenge c_j (dom PCS_ROUND);
  bind V and g tables at c_j (V maintained by prover; g folded by both sides — the
  verifier folds its g table lazily at the end, see Final).
  After the k_i folds: V_{i+1} = V_i bound at (c_0..c_{k_i-1}).
  If i < R:
    P: cm_{i+1} = Commit(chop(V_{i+1}, (mu_{i+1}, nu_{i+1}))); absorb root (PCS_CM).
    V: queries Q_i in [0, 4*2^{mu_i}); open rows of E_i at Q_i (2^{nu_i} entries each);
       absorb rows (PCS_ROWS); alpha_i (PCS_ALPHA); beta_i (PCS_LAMBDA).
       enforced_i = sum_t alpha_i^t * <row_{Q_i[t]}, eq(rs_i, .)>   (rs_i = the k_i
                                                                  challenges just drawn)
       The running sum-check claim is EXTENDED (Julia introduce_new!/glue!):
       C_{i+1} = C_i^{(folded)} + beta_i * enforced_i,
       g_{i+1} = fold(g_i, rs_i) + beta_i * sum_t alpha_i^t L^{(mu_i)}_{x_{Q_i[t]}}.
     Identity: <row_{Q_i[t]}, eq(rs_i, .)> = rs_extend(V_{i+1})[x] (the row fold of the
     level-i commitment equals the extension of the folded vector) — test this directly.
  If i == R: no new commitment; open rows of E_R at Q_R the same way (queries drawn
  AFTER absorbing the last round message), absorb, alpha_R, beta_R; extend claim/g as
  above. NOTE: queries on E_R, rows have 2^{nu_R} entries.

Final: run the remaining mu_R rounds of the sum-check (3 coefficients each, challenges
from PCS_ROUND). Terminal claim: w := V_{R+1}(c_final) (one K element) — the last round
polynomial's value at the last challenge equals w * g(c_final). The verifier computes
g(c_final) itself from its g-table:
  g_table (length 2^{mu0}, verifier-built): start lambda * eq(r[nu0..N), .) over
  {0,1}^{mu0}; per level i: after that level's folds, add beta_i * sum_t alpha_i^t *
  L^{(mu_i)}_{x_{Q_i[t]}} (as vectors over {0,1}^{mu_i}); fold with each round
  challenge. Build/fold lazily in one O(2^{mu0} * (1 + R*queries))-work pass at the
  end (batch inversion inside lagrange_row). Determinism: fixed order.
  Accept iff: all round polys degree <= 2 and running sums consistent (standard
  sum-check state machine, round sums checked against the previous round's poly at the
  previous challenge); Merkle paths valid for every opened row at every level; the
  terminal check w * g_table[0] == last round poly at last challenge.

Determinism: parallel work only in fixed chunk order (column encode, leaf hashing);
prover output must be byte-identical regardless of thread count.

Sizes per opening: sum_i queries * 2^{nu_i} * 16 (rows) + queries * sum_i (mu_i + 2) * 32
(paths) + 3 * 16 * mu0 (round messages) + R * 32 (roots) + 16 (w).

## 5. Soundness argument sketch (row 14-15; W3 makes this rigorous)

- Sum-check: degree 2, mu0 rounds => error <= 2*mu0/|K|.
- alpha/lambda isolation: the composed identity is multilinear in the query
  coefficients; acceptance with a false claim forces a nonzero polynomial of degree
  <= S+1 in (alpha, lambda, beta's) to vanish at the challenge point:
  error <= (S*(R+1) + R + 2)/|K|.
- Codeword binding: for each level, the revealed/extracted V_{i+1} must satisfy
  rs_extend(V_{i+1})[x_q] = <row_q, eq> at S uniformly random x_q. RS(4m, m) over
  D_{mu+2} has distance 3*2^{mu}+1 >= 3/4 * 4*2^{mu}. Two distinct codewords agree in
  at most 2^{mu} - 1 < 1/4 of positions, so each level's check fails with probability
  >= 1 - (1/4)^S unless the prover's vector is the unique codeword consistent with
  the opened rows (unique-decoding radius (4m - m)/2 = 1.5m; the S random points pin
  the codeword: any two candidates differ in >= 3m+1 - (already-agreed) positions).
  PROVEN bounds only — no proximity-gap assumption.
- Merkle binding: opened rows authenticate against the root (SHA-256 collision
  resistance ~2^-128; the check's flip-any-byte probes hit this).
- Fold-at-r instead of fold-at-FS-rho for level 0: soundness of the level-0 binding
  does not depend on the fold point being random (the queries and alpha are); the
  claim value v is bound through the lambda*eq term of the sum-check. This is the
  standard Ligero evaluation-argument pattern.

## 6. Ring switching (mpcs::ringswitch) — from binius-pcs-2024-504 §1.3

Setting: G: {0,1}^l -> GF(2); packed P_G: {0,1}^{l'} -> K, l' = l - 7,
P_G(w) = sum_{u in {0,1}^7} G(u || w) * beta_u with beta_u = K(1 << u_idx) where
u_idx = sum u_i 2^i (u LSB-first are the FIRST 7 variables of G's index; packing =
reinterpret cast of 128 consecutive index positions). Claim: Ghat(r) = v for
r in K^l; reduce to a claim P_G(r*) = v* proven by the Ligerito eval argument.

Protocol (public-coin, transcript continued; dom RING_SW):
 1. P sends s_v := Ghat(v || r_high) in K for every v in {0,1}^7 (128 elements;
    r_high = r[7..l)). Absorb.
 2. V checks v == sum_v eq(r[0..7), v) * s_v. (eq over the low 7 coordinates.)
 3. V basis-decomposes each s_v into bits s_{u,v} = bit_u(s_v); transposes the
    128x128 bit matrix and forms s_u := sum_v s_{u,v} * beta_u (K elements).
 4. V draws alpha_u for u in {0,1}^7 (128 challenges). Sum-check (degree 2, l'
    rounds): prove sum_{w in {0,1}^{l'}} g(w) * P_G(w) = sum_u alpha_u * s_u,
    where g(w) = phi(eq(r_high, w)) = sum_u alpha_u * bit_u(eq(r_high, w)).
    Prover's g table: eq_table(r_high) then per entry the bit-slice dot with alpha
    (byteslice accumulate); P_G table = the packed witness. Challenges rho_0..rho_{l'-1}.
 5. Final: prover sends v* := P_G(rho) (single K element). Verifier computes
    g(rho) = sum_u alpha_u * A^u(rho) by the transposition algorithm:
    maintain a 128x128 bit matrix M = E_{0,0}; for each i in 0..l'-1:
      M <- M + colscale(M, r_{7+i}) + rowscale(M, rho_i),
    where colscale multiplies each COLUMN (read as a K element by basis combination)
    by the ring point coordinate r_{7+i} and rowscale multiplies each ROW by the
    sum-check challenge rho_i; then A^u(rho) = row_u(M) as K element.
    [Corrected per W2-N1: the doc's original scalar labels were swapped; the pinned
    identity A^u(rho) = sum_w eq(rho,w)*bit_u(eq(r_high,w)) is the spec and the
    assignment above satisfies it (three-way derivation in questions-w2.md).]
    (Cost 2*128*l' K-multiplications — matches the paper's count; note colscale needs
    a transpose, a componentwise multiply, and a transpose back.)
    Check g(rho) * v* == final round value; output claim (rho, v*) on P_G.
 Derivation notes: A_{w,u} := bit_u(eq(r_high, w)); the identities
   Ghat(r) = sum_v eq(r_low, v) * Ghat(v || r_high)
   s_u (honest) = sum_w A_{w,u} * P_G(w)
 follow from expanding eq and the packing basis; the matrix recurrence is the tensor
 identity sum_w eq(r_high,w) (x) eq(rho,w) built level-wise with char-2 cancellation
 (verified on random small instances in tests, against the naive direct sum).
 Knowledge error: degree-2 sum-check 2*l'/|K| + step-2 binding (S-Z on the eq
 functional) + final check; total (2l' + 2)/|K| + o. SOUNDNESS.md row 13.

## 7. Mosaic layer (mpcs::mosaic) — Magnetar paper §5.2

Layout: components p_i: {0,1}^{l_i} -> GF(2), i = 1..Nc; choose l = max l_i (+pad) and
Boolean suffixes s_i in {0,1}^{l - l_i} with pairwise DISJOINT subcubes {x || s_i}
(suffix registry: assign greedily by decreasing l_i, canonical order; reject overlap).
G(x || s_i) = p_i(x); zero outside. Registry data structure with suffix -> component
map, disjointness proof by construction, and "zero outside" enforced by the packed
table build (fill zeros then place components — test the placement matches the
registry bit-for-bit).

Free lift (Eq. 4): a claim phat_i(r_i) = v_i lifts to Ghat(r_i || s_i) = v_i —
identity test vs direct MLE evaluation.

Batching: claims Ghat(r_i || s_i) = v_i, i = 1..Nc. Verifier draws alpha_i (dom
MOSAIC_BATCH); sum-check (degree 2, l rounds):
  sum_x (sum_i alpha_i eq(r_i || s_i, x)) * G(x) = sum_i alpha_i v_i.
The h(x) := sum_i alpha_i eq(r_i || s_i, x) table is built by the verifier in
O(Nc * 2^l) (or O(2^l + Nc * 2^{l_i})); the prover runs the sum-check over its G
table times h; terminal claim Ghat(r_G) = v_G at the round challenges r_G; then ring
switch (§6) to a claim on P_G; then ONE Ligerito eval argument (§4) against cm_G.

End-to-end: Commit(P_G) once; open all component claims through the single argument;
tamper any component bit => either the lift/batch identities or the final argument
fails (test).

## 8. Preprocess commitments (mpcs::preprocess) — M3 (shapes fixed from mvm::rom)

ROM: the bytecode table is 2^a_rom rows x W bits with W(a) = 175 + 2*a_rom
(mvm::rom::RomRow::width_bits). Zero-pad the column count to W' = next_pow2(W).
The committed table P_ROM: W' bit-columns, each of 2^a_rom bits, packed into
2^(a_rom-7) K-elements each (a_rom >= 7; the packing position is the row index's
low 7 bits, same convention as ringswitch §6); single Ligerito commitment of the
W' * 2^(a_rom-7) element table (n_rom = a_rom - 7 + log2 W'). Every ROM column is
an ALIGNED subcube of P_ROM, so openings reuse the mosaic machinery: lift the
column claim (a claim on a bit-multilinear over a_rom vars) to P_ROM's cube, batch
with alpha, ring-switch, ONE Ligerito eval argument against cm_ROM.
RAM0: initial RAM image = zero-padded pow2 word table, 2^log_words 64-bit words ->
packed table P_RAM0 of 2^(log_words-1) K-elements (two 64-bit words per element,
low word on low coordinates); n_ram0 = log_words - 1; same opening flow.
vk per ARCHITECTURE wire format: cm_ROM[32] + u32 log_rows (= a_rom) + u32 cols
(= W'), cm_RAM0[32] + u32 log_words. Openings ride in proofs; each carries its own
S-query budget; bytes per opening from the params table (W3); sizes accounted in
the handoff at T=2^12/2^20.

## 9. D6 addendum: F256 challenge field (LANDED spec; supersedes the F128 framing of §4/§6/§7 where they conflict)

D6 escalates all FS challenges and sum-check arithmetic of the pcs stack to
F256 = GF(2^256) (mfield tower step y^2 + y + x^121 over F128). Commitments
stay over F128-valued packed tables — RS encode, rate 1/4, queries S = 64,
cm_G/cm_ROM/cm_RAM0 roots and the committed P_G (128 bits per K element,
d = 7 packing for the commitment geometry) are UNCHANGED.

(1) Eval argument at F256 points (D6 item 2) — LANDED. The claim is
MLE(T)(r) = v with r in F256^N, v in F256, T the F128 committed table. All
eq/Lagrange weights, alpha/lambda/beta, round messages, and the verifier
g-table are F256 (K values embed via `F256::from_k`; Lagrange rows over the
K RS domain embed entrywise). Level >= 1 folded tables are F256-VALUED and
are committed by COMPONENT SPLIT: each F256 entry lo + tau*hi commits as the
interleaved F128 pair (lo, hi) — the level's matrix is the split table of
length 2^{mu_i + nu_i + 1} chopped (mu_i, nu_i + 1), i.e. the column count
doubles; row bytes double at levels >= 1. The enforced term at levels >= 1 is
the PAIRED fold
    enforced_i = sum_t alpha_i^t * sum_c eq256(rs_i, c) * (row[2c] + tau*row[2c+1]),
which satisfies the row-fold identity
    sum_c eq(rs_i,c)(row_x[2c] + tau row_x[2c+1]) = sum_b L_x(b) * V_i(b)
(F256 arithmetic; componentwise this is the K rs_extend of the lo/hi
component vectors — tested in evalarg::tests::identity_paired_row_fold_levels_ge_1).
Level 0 keeps the plain dot with eq256(r[0..nu0), .) over embedded row
entries. Proof size impact vs the F128 model: + S*2^{nu_i}*16 per deeper
level (doubled rows), + 3*16*mu0 (F256 round messages) + 16 (F256 w); the
modeled-bytes table lives in crates/mpcs/src/params.rs (updated). Soundness
reduces to the SAME codeword-proximity/binding statements (codeword entries
stay F128; commit-before-query per level unchanged); all field terms become
Schwartz-Zippel over F256. See docs/SOUNDNESS.md "D6 pcs confirmation".

(2) Ring switch at F256 points (D6 item 3) — LANDED, with one deviation from
the draft contract below. The protocol runs §6 with challenge field L = F256
and packing extended one tower step: an F256 element is the pair (a, tau*b)
of F128 elements, so the packed view
    P~_G(w) = P_G(2w) + tau * P_G(2w+1)      (pair_view of the committed table)
packs 256 BITS per F256 element (d = 8, PACK_SIZE = 256; packing bit u < 128
is P_G(2w) bit u, u >= 128 is P_G(2w+1) bit u-128; equivalently
pack_bits256(bits) == pair_view(pack_bits(bits)), tested). The s-vector has
256 F256 values (s_v = Ghat(v || r_high), v in {0,1}^8, r_high = r[8..l));
the sum-check runs l' = l - 8 rounds; the bit-decompose/transpose and the
verifier transposition matrices are 256x256 with the recurrence
    M <- M + colscale(M, r_{8+i}) + rowscale(M, rho_i)   (F256 scalars)
(rows read as F256 packing elements; `a_rows_transposition` vs the naive sum
is property-tested at lp = 1..=8). The terminal claim is v* = P~_G(rho).

DEVIATION (replaces the draft's "P_G(rho || 0/1) decomposes into the pair
components, then a batched claim with an FS fold"): the pair fold is an
EXACT public identity, not a challenge fold. Write the honest terminal value
as v* = q + tau*r with q = MLE of P_G's even entries at rho and r = MLE of
the odd entries (both F256 values — folding K entries at F256 coordinates
leaves F256, so q, r are NOT the pair components of v*). For every x0:
MLE_{P_G}(x0 || rho) = (1 + x0)*q + x0*r (linearity of the coordinate-0
fold), and the verifier-computed claim
    MLE_{P_G}(c || rho) = A * v*,   c = 1 + tau/MU,   A = tau/MU
holds IDENTICALLY (solve (1+c) = A, A*tau = c => c(1+tau) = tau, using
tau^2 = tau + MU and (1+tau)tau = MU). The ring switch outputs this single
evaluation claim — point [c] ++ rho (l - 7 F256 coordinates; coordinate 0 is
P_G's variable 0, the pair selector), value A*v* — for ONE Ligerito eval
argument; a false v* yields a false claimed value, caught by the argument
itself, so NO extra Fiat-Shamir draw and NO extra soundness term are
incurred (`pair_fold_claim`; property-tested as `pair_selection_identity`
and in `ringswitch_completeness`).

(3) Mosaic batch — LANDED as contracted: claims (usize, Vec<F256>, F256);
alpha_i = challenge_field256(dom::MOSAIC) per claim; h(x) = sum_i alpha_i *
eq256(r_i || s_i, x); degree-2 sum-check over F256 with the {0,1} G table
embedded on the fly (round 0 mask-based on both F256 limbs); terminal claim
Ghat(r_G) = v_G at F256 round challenges.

(4) Transcript framing — LANDED: challenges are `challenge_field256`
(unchanged domain tags); multi-element F256 absorbs (round messages, the
s-vector) are ONE absorb of the concatenated canonical 32-byte lo||hi
serializations (`ringswitch::absorb_f256s`), exactly what an
`absorb_fields256` would be under the pinned MAGNETAR-ABS framing; wire
serialization is canonical 32B lo||hi per F256, length-prefixed
(mprove::wire put_field256/fields256, field256/fields256).

(5) mprove integration — LANDED: the claim_to_k K-image boundary in
mprove/src/pcs.rs is REMOVED; F256 VirtualClaims and stage claims flow into
the mosaic batch natively (prove_pcs / verify_pcs; open_bit_table_claims /
verify_bit_table_claims; memstages_stages mosaic stage).

Size model (S = 64, F256): B(n) per opening — level-0 rows S*2^{nu_0}*16;
levels i >= 1 S*2^{nu_i+1}*16 (pair split); paths S*(mu_i+2)*32 per level;
round messages 3*32*mu0; roots 32*R; final w 32 — e.g. B(12) = 82 528,
B(17) = 93 248, B(24) = 159 488, B(33) = 354 976 (full table in
crates/mpcs/src/params.rs; tests pin measured == modeled).

Envelope: params_for_log_len covers 6 <= n <= 38 with R <= 3 ENFORCED (the
proven CR-only window (R+1)*S <= 256 at S = 64 — margin at R <= 2, exactly at
the bar at R = 3; R = 4 would need 320 > 256 and is filtered; n >= 39 is
rejected loudly). See docs/SOUNDNESS.md "Envelope extension" for the
corner-case derivation (488/2^256 field + 2^-126 RS + 2^-120 Merkle
CR-only / 2^-243 ROM).
