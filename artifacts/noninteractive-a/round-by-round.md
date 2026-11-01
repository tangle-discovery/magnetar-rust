---
kind: evidence
review_pdf_sources: [{"url":"https://angeris.github.io/papers/ligerito.pdf","page":13,"sha256":"829f17f2d00a5201494ce77a88e93e4cf883b467960e749c66b3c3cdeb0d8257"}]
---
# Constructive extraction obligations, e51a5ba

The checked audit at 43c609c is preserved. This continuation closes the elementary
F256/code interface and implements a complete-oracle decoder plus a conservative
authenticated terminal. The production PCS still lacks the primary terminal
vector check. Whole-system knowledge security remains UNKNOWN; manifest zero.

## Exact source and primary endpoint

All 34 files in source-bindings.json were compared with `git show e51a5ba:<path>`
as well as the worktree. In particular evalarg.rs has SHA256
208a72c6537f80c38d2a3978f0314a9d1ed61409f8e6a60a84472af2af31362d;
transcript.rs has SHA256
1c6d6c52d1229ec5517919ab685e2470cf095f87ed465c75b3318411028ab258.

Readable primary: Novakovic–Angeris, May 2025 author paper,
[§6.2, PDF page 13](https://angeris.github.io/papers/ligerito.pdf#page=13),
SHA256 829f17f2d00a5201494ce77a88e93e4cf883b467960e749c66b3c3cdeb0d8257.
Its endpoint receives a full vector before the final query set, checks the
queried matrix projection against that vector's encoding, and checks its inner
product with the remaining public weight vector. This is the induction base in
§6.3, pages 14–16. The mounted text file is unreadable binary-like content;
no theorem was inferred from that corrupted text. The author PDF was retrieved
and extracted locally with pypdf 6.21.4.

| Logical event | Source |
|---|---|
| Bind instance, geometry, G root | c3::bind_c3_statement, before reduction challenges |
| Bind claimed evaluations, batch and ring switch | pcs.rs, mosaic.rs, ringswitch.rs |
| G evaluation point | pair_fold_claim returns one fixed selector followed by fresh sumcheck coordinates |
| Bind first folded commitment, if recursive | evalarg::verify absorbs proof.roots[0] |
| Draw top query subset | sample_queries, U32/U64 words, rejection and duplicate retries, sorted result |
| Authenticate and absorb opened rows | verify_row, then challenge alpha0 and lambda |
| Partial sumcheck | absorb three F256 values before each F256 challenge |
| Bind next folded commitment before current query subset | roots[i] when i<R, then Q_i and rows |
| Glue row constraints | powers of alpha, then beta; claims and weights updated together |
| Source endpoint | remaining mu_R rounds, then scalar proof.w and public g_final |
| Primary endpoint missing from source | final vector plus direct encoding and inner-product checks |

The serialized roots/rows/paths/rounds order is separate from this logical order.
Finite honest/wrong-statement checks validate implementation identities; they
cannot substitute for the endpoint used by the primary induction. The source
terminal predicate imposes one equation on a proof-supplied scalar without an
authenticated reference evaluation. Thus the primary induction cannot be applied
there. The conservative error bound at this unsupported seam is 1. This is a
failure of the claimed proof route; no operational forgery recipe is supplied.

The hash frames are injective on their fixed source domains: Merkle leaves use
`0x00 || u64_be(index) || row`, internal nodes `0x01 || left || right`;
transcript initialization uses MAGNETAR-TS, absorption MAGNETAR-ABS followed by
domain, length, data and previous state; challenge families use distinct
MAGNETAR-CHAL/U32/U64 prefixes followed by domain, state and u32 counter.
Merkle depth and row width come from bound geometry. These disjoint prefixes
support independent oracle subdomains in the ideal-hash model. They do not
establish CMS's transcript/extraction correspondence or prevent counter wrap.

For an accepted canonically serialized PCS opening (whose parser derives every
path depth from geometry), set d_i=mu_i+rate_log and s_i=min(S,2^d_i).
Verifier SHA-256 API calls, excluding statement binding/genesis, are exactly:

    Merkle: sum_i s_i*(d_i+1)
    absorption: R + sum_i s_i + mu_0
    field draws: mu_0 + 2*(R+1)
    raw index draws: A >= sum_i s_i, including ALL retries.

The ledger gives this account for every schedule. At n=36 the first three
terms are 15,794, 629 and 38; A>=596, totaling at least 17,057. SHA compression
blocks are separate from ideal-oracle calls. This establishes a source-derived
minimum and a formula parameterized by actual retries, rather than treating an
honest minimum as an adversary/verifier cap.

## Algebra and a constructive complete-oracle extractor

Let K=F128 and F=K[tau]/(tau^2+tau+MU), exactly mfield::tower256. Let G be any
source RS generator with entries in K. For an F-valued matrix A, write
Phi(A)=(lo(A),hi(A)) with paired columns as split_table does. K-linearity gives

    Phi(G A) = G Phi(A).

For every row, Phi is bijective. A difference row is zero before splitting iff
it is zero after splitting. Therefore interleaved ROW distance, not merely
componentwise distance, is preserved exactly. On the distinct tower domain,
degree-<k polynomials over F have at most k-1 roots. The extension code's distance
is m-k+1, as for the base code. The tensor basis has degree-b leading term X^b,
so its triangular change of basis is invertible. Lagrange and tensor messages
therefore describe the same RS code space; their recovered message tables differ
by the known invertible basis change.

The isolated Rust implementation in anchor-check/src/main.rs is constructive:

1. For each complete oracle column, set t=floor((m-k)/2). Solve the rectangular
   Berlekamp–Welch equations for Q and a monic E, with deg Q<k+t and deg E=t.
2. Divide Q by E; reject nonzero remainder, wrong degree, duplicate domain
   points or more than t disagreement positions.
3. For all columns together, count the UNION of disagreement rows and require
   at most t. Independent per-column radii alone would be insufficient.
4. Invert the actual source generator on k distinct domain positions, recovering
   the original tensor or Lagrange message table.

If a column has <=t errors, a valid solution exists by multiplying its true
error locator to degree t. For any solution, Q-Ef vanishes on at least m-t
positions and has degree <k+t. Since m-t>=k+t, it is zero, so division recovers f.
Uniqueness follows from 2t<m-k+1. Gaussian elimination and polynomial division
take polynomial time in complete oracle length (a simple O(c m^3) bound for c
columns). This argument includes underdetermined locator systems. The global row
check preserves the interleaved promise.

At level zero, input symbols are in K. Uniqueness (or K-linear elimination)
keeps the decoded base table in K. For higher levels, merge each authenticated
pair into F before decoding. This proves an efficient extraction algorithm from
a COMPLETE nearby oracle. CMS's compressed database may reveal only partial
trees; no extraction from sparse openings is claimed by this algorithm.

The G opening has a further source-specific detail: pair_fold_claim fixes its
first point coordinate to c=1+tau/MU. Put A=tau/MU. Then for a,b in K,

    (1+c)a + cb = A(a + tau*b).

Since A is nonzero and (1,tau) is a K basis of F, this map is injective, commutes
with G, and preserves row equality. Its inverse divides by A and splits the
components. Thus this coordinate is an exact conversion of base-field pairs,
not an additional uniform F256 challenge. The native prototype checks the actual
source constants on 128 pairs including high limbs. The remaining coordinates
still need their proper round-by-round randomness argument.

## Local round-by-round predicate and its limit

For a fixed authenticated table and public weight table, define a sumcheck state
by equality of the current claim with the true remaining sum, retaining failure
once a syntactic or sum-consistency check fails. A prover polynomial satisfying
the sum check cannot turn a false sum into a true one before the next challenge:
its difference from the true round polynomial is a nonzero polynomial of degree
at most two. A fresh uniform F256 challenge hits its roots with probability at
most 2/2^256. When no variables remain, evaluating the authenticated reference
table locally gives the required terminal implication.

Likewise, if S row residuals are fixed before alpha, their powers-of-alpha batch
is a nonzero polynomial of degree <=S-1 unless all residuals vanish. Its
cancellation probability is <=(S-1)/2^256. A fresh scalar gluing two fixed
residuals contributes <=1/2^256. These are conditional LOCAL transition bounds.
They rely on an authenticated table and fixed earlier residuals; they do not
certify the complete composed IOP, the proximity step, undefined verifier
messages in CMS §8.6, or the current unanchored endpoint.

## Two constructive terminal repairs for the PCS owner

The isolated prototype implements the conservative alternative: receive the full
last message table, re-encode it with the existing basis/rate and standard Merkle
hash, require its root to equal the already-bound last commitment, and evaluate
its terminal value locally. For R=0 it is the top K table; for R>0 it is the
component-split last F256 table. Its evaluation point must contain exactly the
remaining coordinates. The anchor restores the missing reference evaluation
conditional on the commitment extraction/binding game; it does not prove that
game. The prototype supports the existing maximum bottom table of 2^21 K
entries; native arithmetic checks use small tables. It changes no production
module, field, hash, transcript, PCS, manifest or deployed proof bytes.

The smaller primary route follows §6.2: send y of length 2^mu_R before Q_R,
bind it in the shared transcript, check every sampled folded row against the
corresponding generator row applied to y, and check the running inner product
directly. Remove the remaining mu_R degree-two rounds and scalar. For R=0,
send the initially folded vector before Q_0. This is an interface repair for
root/totalPCS, whose ownership is preserved. No hash-chain change can replace
the missing row/inner-product checks.

Exact net bytes, keeping the current schedule:

    conservative extra = 16 * 2^(mu_R+nu_R+[R>0])
    primary vector extra = 32 * 2^mu_R - 96*mu_R - 32.

At n=36, dims=[(30,6),(25,5),(20,5),(15,5)]: current modeled opening is
1,099,648 bytes, the conservative supplement is 33,554,432 bytes, and the
primary vector route adds 1,047,104 bytes net. All 31 actual schedules n=6..36
are independently checked against native params.rs. The inherited size model
charges S rows even when the domain is smaller; below n=12 it may overstate
the old proof size. The extra-byte formulas remain exact for the proposed
message change. These figures are per opening; no singlePCS completion is
inferred and no redesigned schedule is priced as if already deployed.

## Query streams and CMS/CDHZ mapping

CMS full version Theorem 8.6, January 14 2020, requires round-by-round knowledge,
not an ordinary total interactive union bound. Its §8.6 strengthens the notion
when challenge messages lie outside the hash chain: verifier messages can be
undefined and later filled, with the transition condition applying to EACH
such missing message. See [PDF page 47](https://eprint.iacr.org/2019/834.pdf#page=47).
The current CHAL/U32/U64 calls do not update the absorbed state. The counter and
domain tags prevent repeated inputs only until the counter wraps. This is the
stronger-premise route, even if the message absorption order is correct.

For U_w with range n, L=floor((2^w-1)/n)*n. The source rejects 1-L/2^w of
raw words. After j distinct queries it also discards duplicates, so one raw
word produces a new index with probability (L/2^w)*(n-j)/n. Conditional on a
new index, it is uniform over the remaining positions. Sorting therefore yields
a uniform S-subset, while preserving a variable consumed counter. The expected
number of raw words is sum_j (2^w/L)*n/(n-j), which is not a worst-case cap.

For a FIXED prefix with fresh independent raw words before wrap, at most
S*(1-(L/2^w)*(n-S+1)/n)^b bounds the probability that some distinct draw needs
more than b attempts. The ledger computes this exact rational expression for
b=256. It does not apply that honest/fixed-prefix tail to adaptively chosen
prefixes. The production sampler has no such cap; its function named capped
only checks S<=n. Verifier/extractor overhead in the theorem remains unbounded
by a checked source cap.

At n=2^33,S=149 the uniform subset space needs at least 4052 bits of entropy.
A single 256-bit hash output cannot supply that uniform message. The source
uses independently addressable hash calls. Treating the whole query set as one
CMS random message therefore needs a reduction, not a label change. Treating
the raw draws as separate messages also changes the round-by-round predicate:
for example, a sequential repetition test's last successful scalar draw has
the conditional single-draw error rather than the product of all earlier
miss probabilities. A product query bound cannot silently become the strong
per-message knowledge error. This is an exact interface limitation of the
present route, not an impossibility theorem for every QROM analysis.

CMS's explicit 6(t^2 epsilon+4t^3/2^lambda) remains an INTERMEDIATE database
soundness expression. The knowledge theorem and database/oracle transfer still
carry constants and overheads not established here. A stronger challenge chain
could target CMS's ordinary premise if implemented exactly as its construction,
but would still need the terminal, composed IOP knowledge and vector-message
proofs. No chain-only repair is implemented or certified.

CDHZ 2025/2166 remains the next adaptive extraction route. Primary full-PDF
requests to IACR, CORE and the mirror returned 403; EPFL exposed only a license
bundle. The author slides were obtained and classified as slides, not a full
primary theorem. No concrete CDHZ bound is imported from an abstract or talk.
Exact receipts are in continuation-downloads*.json. report_blocked was called
for exposed web and exec tools; the coordinator returned unknown-tool. Work
continued with the author Ligerito paper and executable local extraction.

## Verification status

Run `python3 scripts/security-ledger-a.py`: 28 negative controls reject, with
whole_system_bits=UNKNOWN. `--require-full` exits 1. Run
`python3 artifacts/noninteractive-a/check-native-a.py`: 32 source tests pass,
14 isolated positive cases and 21 rejected controls pass, and 31 byte schedules
match. The native receipt binds the toolchain, source/prototype hashes and logs.
The first compile failure, missing-cargo failure and recovery are retained.
The fixed selector, complete-oracle decoder and terminal adapter are constructive
partial progress; integration, complete knowledge premises and the full QROM
bound remain open. No adversary regime or security target was narrowed.
