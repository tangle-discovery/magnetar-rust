# PCS composition review: MosaicPCS over Ligerito as implemented

Scope: step 7 of Construction 3 (paper section 5.5) as the code runs it: every
outstanding evaluation claim on a component of G, plus the claims on the two
preprocessed tables ROM and RAM0, down to the verifier's accept or reject. The
review names each reduction in the chain, the premise it rests on, its error
term in the implemented regime, and the exact verifier check that enforces it.
The last section states what this review does not establish and why.

Regime (fixed, never moved by this review): S = 149 queries per partial level,
rate 1/8 (`crates/mpcs/src/params.rs` QUERIES, LOG_INV_RATE), challenge field
E = GF(2^256) (`mfield::tower256::F256`, the D6 escalation of docs/SOUNDNESS.md),
committed field K = GF(2^128), Reed-Solomon proximity within the unique-decoding
radius only (paper section 6.1, its reference [5]; no proximity-gap conjecture).
Every error below is a per-proof term; the union over the chain is given at the
end, conditional on the premises listed with it.

Code reviewed at this branch head: `crates/mprove/src/c3.rs` (statement
binding, stage order), `crates/mprove/src/pcs.rs` and `pcs/total.rs` (claim
lifting, the three-table reduction), `crates/mpcs/src/mosaic.rs` (batching),
`ringswitch.rs` (ring switching), `evalarg/total.rs` (joint authenticated fold),
`evalarg.rs` (terminal Ligerito argument), `commit.rs` and `rs.rs` (encoding
and Merkle commitment), `crates/mhash` (SHA-256 Merkle, transcript).

## 0. What the verifier holds and what it never trusts

The verifier holds the 155-byte key (ROM root `cm_rom`, RAM0 root `cm_ram0`,
geometry), the public instance (input, output, requested cycles) and the proof.
It never holds the program, the witness, or any table. Every claim list it
batches is derived by the verifier itself from the public geometry and the
earlier stages' transcripts (`vs_claims_to_components`,
`stage_claim_to_component`, `canonicalize` in `pcs.rs`; the ROM and RAM0 claim
lists from the Shout and memory stages), never read from the proof. The only
proof fields that are values (round polynomials, the s-vector, opened rows,
terminal vectors, `v_G`, `v*`, `w`) are each consumed by a check that would
fail if they were wrong; none states its own validity.

## 1. Statement binding and the single commitment

Paper: step 1 of Construction 3, "the protocol's only commitment".

Implementation: `prepare_pcs` (pcs.rs) builds the packed table P_G of G
(128 bits per K word) from the witness bits and the auxiliary tables with no
transcript input, and `commit::commit` returns `cm_G`, the SHA-256 Merkle root
over the rows of the tensor-basis Reed-Solomon encoding of P_G chopped
(mu_0, nu_0) = (17, 6) at the 2^16 geometry. `bind_c3_statement` (c3.rs)
absorbs, before any verifier challenge, the key bytes, QUERIES, LOG_INV_RATE,
PACK_VARS, the full mosaic geometry (l, every component's code, width, suffix
length and suffix), the three parameter schedules (queries, rate, basis, dims)
and the shared terminal schedule, the input, the output, the requested cycle
count, the canonical header (log T, retired) and `cm_G`.

Premise: the transcript contains every prover message before the challenge it
influences (Fiat-Shamir in the random-oracle model, SHA-256 transcript,
`mhash::transcript`). Error term: none at this step; the compiler loss is the
separate gap `noninteractive-soundness-loss` (root), not re-derived here.

Verifier check: the verifier recomputes this prefix itself from the key, the
public instance and the proof header, so a proof against another key, another
output or another cycle request produces a different transcript and every
later challenge-dependent check fails (observed: the gate's cross-key,
changed-output and changed-request controls reject on all 15 guests).

One commitment per proof holds: `cm_G` is the only root a prover sends before
the challenges. The two further roots a proof carries, `cm_1` inside the
terminal Ligerito argument and `folded_root` in the joint fold, are internal
recursive commitments of the evaluation argument itself (as in Ligerito's own
levels), sent after `cm_G` and after the claims are fixed; they commit to
folds of already committed data and carry no new witness.

## 2. Lift: a component claim is a claim on G (exact)

Paper: equation (4), G(r || s_i) = p_i(r).

Implementation: `MosaicLayout` places component i on the index block
[s_i << l_i, (s_i + 1) << l_i) of the 2^l cube (LSB-first variables; the suffix
occupies the high l - l_i variables); `build_g_direct` zero-fills outside the
blocks. `lift_claim` appends the Boolean suffix bits to the point. The verifier
recomputes the same layout from the key geometry (`mosaic_layout_for`) and
rejects a geometry outside the envelope (`bind_c3_statement`).

Premise: disjointness of the subcubes (`suffix_subcubes_overlap`, property-
tested against literal block intersection) and zero fill outside the blocks.
Error term: 0 (an identity of multilinear extensions).

Verifier check: none needed beyond recomputing the layout; a claim that names a
component outside the layout is rejected by `validate_claims`.

## 3. Batching: Nc claims on G to one claim G(r_G) = v_G

Paper: the degree-two sum-check of section 5.2, knowledge error O(l)/|K|.

Implementation (`mosaic::verify_batch`): the verifier absorbs every (i, r_i,
v_i) (dom MOSAIC), draws alpha_m per claim, forms the claim sum_m alpha_m v_m,
and runs l = 30 rounds; each round it absorbs the three coefficients, checks
p(0) + p(1) equals the running claim (`cmsg[1] + cmsg[2]`, the stored
convention), draws rho_k and sets the claim to p(rho_k). At the end it
evaluates h(r_G) = sum_m alpha_m eq(r_m, r_G[..l_i]) eq(bits(s_i), r_G[l_i..])
in closed form (O(Nc l)) and checks h(r_G) v_G = claim. It also checks that the
proof's echoed r_G equals the challenges it drew.

Prover side (not trusted): `blockwise_batch` computes the same round
polynomials from the packed bits; its bit-plane and bound-table paths are
pinned byte-identical to the dense reference prover
(`bitplane_rounds_match_materialized_reference`,
`blockwise_capped_tabs_match_eager`).

Premises: the alpha_m are drawn after every claim is absorbed; the rho_k after
each round message. Error terms, in units of 1/|E| = 2^-256: 1 for the
alpha-combination (a nonzero linear form in the alpha_m vanishes with
probability 1/|E|) plus 2 l = 60 for the sum-check (degree 2 per round), total
61 / 2^256 (docs/SOUNDNESS.md row 12 in the D6 field). The claimed value v_G
is not absorbed here; it is bound in step 4.

## 4. Ring switching: G(r_G) = v_G to one claim on the committed P_G

Paper: ring switching [13] (binius-pcs-2024-504 section 1.3), a public-coin RoK
that sends no commitment.

Implementation (`ringswitch::check_ringswitch`), with d = 8 packing variables
(256 bits per E element; the committed table is the 128-bit split, pair view
P~_G(w) = P_G(2w) + tau P_G(2w+1)):

1. The prover sends s_v = G(v || r_high) for the 256 Boolean v. The verifier
   checks sum_v eq(r_low, v) s_v = v_G. This is the check that binds v_G.
2. The verifier absorbs s, draws alpha_u (256 values), bit-transposes s into
   s_u, and runs the l' = l - 8 = 22 round degree-two sum-check for
   sum_w g(w) P~_G(w) = sum_u alpha_u s_u, with the same per-round checks as
   step 3.
3. The verifier absorbs the prover's v* = P~_G(rho), evaluates g(rho) by the
   256x256 bit-matrix transposition algorithm (pinned against the naive sum by
   `transposition_matches_naive`) and checks g(rho) v* = claim.
4. `pair_fold_claim` turns (rho, v*) into the claim MLE(P_G)(c || rho) = A v*
   with the public constants c = 1 + tau/MU, A = tau/MU (the selection identity;
   exact, no challenge).

Premises: the packing basis identity and the selection identity are algebraic
identities (unit-pinned); the alpha_u and rho are drawn after s and after each
round message. Error terms: 1 (alpha_u combination) + 2 l' = 44 (sum-check),
total 45 / 2^256 (row 13 in the D6 field). The binding of s_v to the committed
table is not assumed here; it is what the remaining steps prove, because a
false s_v changes the claimed value on P_G that step 5 and 6 check against
`cm_G`.

## 5. The joint authenticated fold: three committed claims to one terminal claim

This is where the implementation departs from the paper's text and the review
is most needed. The paper assumes the verifier evaluates the public ROM itself
(section 5.1, Construction 3 step 6). The delivered verifier cannot (the key is
155 bytes and the program is absent), so ROM and the initial RAM are committed
at preprocessing (`preprocess::commit_rom`, `commit_ram0`, roots in the key)
and their claims are proved against those roots. Steps 2 to 4 run once per
table (ROM and RAM0 use `reduce_bit_table_claims`, the same batching and ring
switching with Lagrange-basis parameters), giving three committed evaluation
claims (cm_i, params_i, point_i, value_i), i = G, ROM, RAM0, in that order.

Instead of three Ligerito arguments, `evalarg::total` runs one
(`totalpcs-terminal-d.md` and artifacts/root-a/totalpcs/design.md describe the
design):

1. Statement absorption: VERSION, the ordered labels, every table's params and
   basis, root, point and value (`absorb_statements`).
2. The prover folds each table at the low nu_i coordinates of its point,
   V_i(b) = sum_c eq(point_i.low, c) T_i(c, b), places the V_i on disjoint
   suffix blocks of one table H over m = ml.l() variables, and commits the K
   split of H as `folded_root`, absorbed before any query.
3. For each table in order the verifier draws S_i query positions (capped at
   the row count for a table whose codeword is fully revealed), absorbs the
   opened rows and paths, and checks every row against the ORIGINAL root
   (`verify_row(&s.root, ...)`): cm_G from the proof prefix, cm_rom and
   cm_ram0 from the key.
4. Only then, per table, alpha_i, lambda_i, gamma_i are drawn (`terms`). The
   verifier forms C_i = lambda_i value_i + sum_j alpha_i^j <row_ij,
   eq(point_i.low)> and the joint claim sum_i gamma_i C_i.
5. Joint degree-two sum-check over m rounds (same per-round checks).
6. Terminal: the verifier evaluates g(r) = sum_i gamma_i eq(bits(suffix_i),
   r_high) [lambda_i eq(point_i.high, r_low) + sum_j alpha_i^j
   MLE(row_ij)(r_low)] in closed form (suffix weights, `eq_points256`,
   `lag_level_sum`: the tensor rows are rank-one and fold in O(S k) field
   operations, the Lagrange rows by the additive FFT; both pinned against the
   materialized reference by `g_closed_form_matches_materialized`) and checks
   terminal_value g(r) = claim; it absorbs terminal_value and applies
   `pair_fold_claim` to obtain one claim on the K split of H.
7. The canonical Ligerito argument (step 6 below) proves that claim against
   `folded_root`.

Premises and error terms per table i (N_i codeword rows, k_i message rows,
d_i = N_i - k_i + 1, t_i = floor((N_i - k_i)/2)):

- (P1) Proximity, near branch. If the S_i opened rows of the original oracle
  are within t_i of an interleaved codeword, the sum-check identity
  encode(H_i)[q_ij] = <row_ij, eq(point_i.low)> at S_i uniformly random
  positions (drawn after both roots are fixed) forces H_i to be that
  codeword's fold: a wrong H_i agrees on at most N_i - d_i + t_i positions, so
  the miss probability is at most ((1 + rho)/2)^S_i = 2^-123.68 at S = 149,
  rate 1/8 (`proximity::RowGeometry::miss_factors`, exact rational factors,
  enumerated exhaustively on small shapes; the far/near parity corner is kept
  separate in `far_miss_factors`). A fully revealed oracle (S_i >= N_i)
  contributes no term.
- (P2) Proximity, far branch. If the original oracle is farther than t_i from
  every interleaved codeword, the fold at eq(point_i.low, .) is itself far
  with probability at least 1 - theta N_i / |E| for theta fresh uniform
  coordinates (the tensor proximity-gap theorems within the unique radius,
  Diamond-Gruen, CiC 1(4), Theorems 1 to 3, as `proximity.rs` records), and
  then (P1) applies to the far word. The premise is that point_i.low consists
  of coordinates drawn after the oracle was fixed: for G, point_G.low are
  ring-switch challenges rho drawn after cm_G; for ROM and RAM0 the roots are
  fixed at preprocessing before anything. The term is theta N_i / 2^256 with
  theta = nu_i and N_i <= 2^26 at every supported geometry, below 2^-225.
- (P3) Merkle binding. Each opened row is authenticated to its root by a
  SHA-256 path (`merkle_verify` framing: leaf = SHA-256(0x00 || index || row),
  node = SHA-256(0x01 || l || r)). The error is the collision-finding
  probability over the opened digest equations; in the declared QROM
  accounting it is (number of opened digests) 2^-256, under 2^-230 at every
  geometry (docs/SOUNDNESS.md row 15 Merkle line).
- (P4) Field terms of the joint argument (units of 2^-256): alpha_i isolation
  sum_i (S_i - 1); lambda_i isolation k (one per table); gamma mixing 1; the
  joint sum-check 2 m. `evalarg::total::conditional_field_budget` computes
  exactly these from the statements. At the 2^16 geometry (m = 19, three
  tables, S = 149, 8 and 8 for the two fully revealed small tables) the sum
  is under 2^-247.

Verifier checks for each: (P1), (P2) the row openings and the query sampling
order (rows before alpha); (P3) `verify_row` per row; (P4) the per-round
checks and the terminal check. `check_query_budget` (pcs/total.rs) recomputes
the number L of partial query-bearing levels from the public geometry and
rejects any statement whose union L ((1 + rho)/2)^S exceeds 2^-120; the
transcript also binds S, the rate and every schedule, so a proof produced
with other parameters fails the prefix.

## 6. The terminal Ligerito argument

Paper: one PCS evaluation argument (Ligerito, ePrint 2025/1187).

Implementation (`evalarg::verify`) on the committed K split of H with
schedule dims = [(mu_0, nu_0), (mu_1, nu_1)] = [(13, 6), (10, 3)] at the 2^16
geometry (R = 1):

- Level 0: the prover sends cm_1, the commitment to V_1 = H bound at the
  claim's low nu_0 coordinates (a fold at claim coordinates, which here are
  joint sum-check challenges drawn after folded_root). The verifier draws
  S = 149 query positions on E_0, absorbs and authenticates the rows against
  folded_root, draws alpha_0 and lambda, and forms the claim C_1 = lambda v +
  sum_t alpha_0^t <row_t, eq(r_low)> with g_1 = lambda eq(r_high, .) +
  sum_t alpha_0^t L_{q_t}(.).
- Level 1: nu_1 = 3 sum-check rounds bind V_1 to V_2; the prover then
  discloses V_2 in full (the bottom vector, 2^10 E elements), which the
  verifier absorbs BEFORE drawing the level-1 queries ("LIGERITO-TERMINAL-V1"
  framing). The verifier authenticates the level-1 rows against cm_1, draws
  alpha_1 and beta_1, extends the claim by beta_1 enforced_1 and g by the
  level's rows, then runs the final mu_1 = 10 rounds.
- Terminal: the verifier evaluates the disclosed bottom vector's multilinear
  extension at the final challenges itself (`fold_slice`), requires the
  prover's w to equal it, and checks w g(c_final) = claim with g evaluated in
  closed form.

Premises and error terms (units of 2^-256 unless stated): sum-check 2 mu_0 =
26; alpha/lambda/beta isolation S(R + 1) + R + 2 = 301; proximity per partial
level ((1 + rho)/2)^S for each of the R + 1 = 2 levels (near branch, (P1)
applied to E_0 against folded_root and to E_1 against cm_1), far branch
theta N / |E| per level with theta = nu_0 and nu_1 fresh challenges; Merkle
binding (P3) per opened row. The disclosed bottom vector closes the
terminal-oracle-binding gap of run d's finding: w is no longer a scalar the
prover supplies after all challenges; it is the verifier's own evaluation of a
vector fixed before the last query set, and that vector is tied to cm_1 by the
level-1 row openings through the sum-check identity, with the level's
proximity error.

## 7. Conditional union for one proof at the 2^16 geometry

Query-bearing partial levels: G top (1) + terminal (2); ROM and RAM0 tops are
fully revealed at this program size (their codewords have at most 2^7 rows),
so L = 3 and the proximity union is 3 x 2^-123.68 = 2^-122.1 (the e-stage
table's "122.096 bits"; `check_query_budget` admits up to L = 10 at 2^-120.36,
the envelope corner of params.rs). Field terms, units of 2^-256: batching 61
(G) + at most 2 (2 l_i + 1) for ROM and RAM0; ring switching 45 + two smaller
tables; joint argument under 2^9; terminal argument 327; far-branch and Merkle
terms under 2^-225. The whole field side is below 2^-245, so the per-proof
error is the proximity union, 2^-122.1, within the 2^-120 budget with 2.1 bits
to spare.

These are the errors of the interactive public-coin protocol. The
Fiat-Shamir compiler's loss (the number of challenge draws a prover can grind,
N_ch, docs/SOUNDNESS.md row 16) and its exact theorem are the root's
`noninteractive-soundness-loss` gap and are not re-derived here.

## 8. What this review does not establish, and why

1. Independent review. The derivation above is the implementer's own reading
   of the code against the paper, pcs-design.md, SOUNDNESS.md and the
   proximity module. The gaps `single-evaluation-argument` and
   `terminal-oracle-binding` ask for an extraction/composition review that is
   independent of the implementer; this page is the input to that review, not
   its outcome. Until a reviewer outside this worker (the claims auditor on
   another model family, or the outside expert the anchors name) reads it,
   the two gaps stay declared.
2. A composition theorem for the multi-oracle fold. The paper composes
   reductions sequentially by the RoK composition theorem ([26]) with a single
   PCS evaluation argument as the terminal argument of knowledge. The joint
   fold of section 5 is a terminal argument for THREE committed claims that
   shares one sum-check and one Ligerito instance. The extractor sketch is
   standard (per table: (P1)/(P2) give the unique near codeword and its fold;
   the joint sum-check with independent gamma_i isolates each table's
   identity; the terminal Ligerito argument extracts H), and every error term
   is listed, but the write-up of the extractor as a theorem with the
   adaptive multi-oracle case treated explicitly is what an independent
   reviewer should check, not what this page proves.
3. A source-compatible Construction 3 argument. The paper's step 6 reads ROM
   as public; here ROM and RAM0 are committed tables whose claims pass through
   the same PCS. The argument that this is a faithful extension is: the key
   binds cm_rom and cm_ram0 (collision resistance), the preprocessor derives
   them from the program alone, so an extracted ROM table equals the
   preprocessed one, and the bytecode lookups of step 6 then refer to the
   program's own ROM. The claims auditor must agree that this substitution
   keeps claim `shout-bytecode` ("lookups into the preprocessed table only")
   and `mosaic-pcs` ("one commitment per proof") as stated; this page records
   the argument for that ruling.
4. The far-branch premise for every fold point. (P2) needs each fold's
   coordinates to be fresh after the oracle is fixed. This holds for the
   folds the code performs (ring-switch and joint-sum-check challenges), and
   the terminal argument's level-0 fold at the claim point is a fold at joint
   sum-check challenges drawn after folded_root. A future caller that opens
   a table at a point chosen before its commitment would void (P2); the API
   does not prevent that, so it is a premise on the callers, recorded here and
   in proximity.rs.
5. Exact byte accounting. `evalarg::total::byte_breakdown` and the codec
   `to_bytes`/`from_bytes` fix every length from the public geometry and
   reject a truncated or extended section; the per-section byte ledger at
   2^16 (Mosaic section 674,192 of 1,010,164 bytes) is in the e-stage table.
   A full re-derivation of the terminal format's bytes against the paper's
   proof-size model belongs to the proof-size team and is not repeated here.

## 9. Where a corrupted proof fails

For the gate's probes, the first check that catches each: a flipped byte in
an opened row or path fails `verify_row` (P3); in a round polynomial, the
p(0) + p(1) = claim check of that round; in the s-vector, the eq check of
step 4.1; in the bottom vector, the terminal equality w = MLE(terminal)(c); in
cm_1 or folded_root, the row authentication of the next level; in `v_G` or
`v*`, the step-4 eq check or the terminal identity; a changed output, key or
cycle request changes the transcript prefix so the first challenge-dependent
check fails (observed on all 15 guests, `CHECK_ALL_GUESTS PASS 15/15`).
