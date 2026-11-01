# Checked virtual discharge integration

The patch drains virtual witness evaluations into authenticated residuals and
selects only direct witness subcubes for the early commitment. It is a checked
construction repair. Established security remains **0**: a complete composed
interactive knowledge bound and a theorem covering the actual noninteractive
transcript, including the queue's child transcripts, are not supplied here.

Apply `integration.patch` to `0aac4a7` after importing that branch's consumer
source. The patch includes the explicitly inherited canonical joint PCS source
`02f274e1df31ea12564da80c41e1b078440b2a51`; reconcile that dependency with the PCS
owner before applying to a newer PCS implementation. This worker changed C3
only in the disposable validation checkout. Production C3's original SHA256 is
retained and checked by `freeze_integration.py`.

## Consumer and residual inventory

| Virtual source | Actual verifier-owned consumer | Remaining authenticated sources |
|---|---|---|
| Pc, Fetch | Claim-taking linear Shout lookup plus exact-one OHF refinement | Existing OHF and ROM key |
| Rs1v, Rs2v, Rdv | Twist I2/I3/I1 at the incoming point, then every CPU address/port link | Existing register OH components, IncRegs, direct Alu/Flags, Shout requests |
| RamR, RamWv | Twist at the incoming point, initial-memory identities, and both effective-address links | Existing RAM OH components, IncRam, direct Alu, Shout requests, RAM0 key |
| RamWa | Aligned byte-address pullback to the existing three word-address OH chunks | Existing RAM write OH components |
| ShiftOut | BinaryRouter at the incoming output point | Rs1v returned to Twist; Fetch selectors returned to Shout |
| StateIn, StateOut | Strict/inclusive IncState prefix identity and key initial state | Direct IncState |

Only Alu, Flags, StoreCopy, LowBits, Tape and IncState witness subcubes enter G.
The unchanged registered auxiliaries also enter G. ROM/RAM0 retain the roots
from input-free preprocessing. All three oracles feed the same canonical joint
evaluation argument. Neither a virtual witness component nor an unconsumed
virtual request is accepted at the terminal boundary.

The queue also consumes the legacy stages' virtual residuals, including state
boundary/continuity and freshly sampled memory/Router/Shout claims. Proving VS's
eleven requests alone would omit those obligations. The native integrated
Fibonacci proof executes **1059 queue steps**, not the standalone probe's462.

## Source identity and coordinate order

VS emits `[instance, local-column]`. Components use `[local-column, instance]`.
The partition preserves the public VS layout ordinal; `LocatedClaim` carries
`WitnessLocation { start, log_columns }` from the canonical Layout. The resolved
identity is `(PolyId, variables, location)`, never the first matching code and
dimension. Actual Alu contains equal-size subcubes, so discarding location would
misidentify some CPU-address residuals. Key/auxiliary sources have no witness
location. The final verifier constructs the geometry and the complete request
list itself; the proof never supplies component indices.

The cryptographic packing control changes every virtual source bit while
holding direct/auxiliary bits fixed: cmG is unchanged. Changing a direct bit or
an auxiliary bit changes cmG. A hidden virtual component or duplicate source
identity is rejected. Thus the repair removes virtual bytes from the actual G,
not merely from a list of labels.

## Field, transcript and codec obligations

Witness and auxiliary tables remain bit-valued and packed over canonical F128.
VS, the new consumers, their points and their serialized values retain both
F256 limbs. Native high-limb tests use the actual libraries. No field, hash,
transcript framing, ring-switch or Ligerito implementation is replaced.

The canonical Transcript is not Clone. The queue uses a full F256 parent
challenge as a canonical child-transcript seed. Public request identity, point
and value precede each seed. Every child message is bound by the child protocol,
and the complete child proof bytes enter the parent before its next challenge.
All public queue parameters and the early cmG are bound. The new C3 version and
the exact direct source locations are included in the bound statement. This
construction still needs the NI specialist's theorem; native rejection does
not establish a ROM/QROM knowledge bound.

The queue codec has an explicit version, exact consumption, at most32768steps,
at most4parts per step, a1MiB part cap and256MiB section cap. The ScProof
adapter preflights at most64rounds,8coefficients per round and2048finals before
calling the existing codec. Existing Twist/Router/one-hot codecs retain their
own shape gates. Missing, unused, reordered and wrongly owned consumer proofs,
trailing/truncated encodings and oversized counts reject. These are resource
bounds, not security parameters.

For public-coin accounting, a Pc/Fetch pullback, state prefix or RamWa pullback
has per-variable degree at most2. A CPU-address link has degree at most5 per
cycle variable and a separate random linear compression term of at most
`1/2^256`. Count every repeated request. Existing Twist, Router, exact-one,
batching, ring-switch, joint-query, extraction and hash/NI errors remain separate
charges. No arithmetic here is asserted as a complete certificate.

## Measured checks and limits

The locked offline release builds. An integrated native honest Fibonacci proof
accepts with a155byte key and3727688proof bytes. Seventeen targeted native
substitutions reject, including both virtual-terminal limbs and the joint
terminal. `selfcheck.sh` passes14/14 with0skips. The adapted current-binding
probe rejects the unsatisfiable relation and an adaptive polynomial with65byte
edits. The original helper first failed because it parsed the legacy PCS codec;
that failed trace and the source-compatible repair are retained.

Inherited consumer diagnostics pass87cases and reject7degraded scorer canaries.
Actual dual-SIMD/VS diagnostics cover Fibonacci, hot-cell increment, stream copy
and64bit immediate shifts:11honest virtual instances and11changed-value controls
per guest. Real mspartan and F256 consumer-library tests pass. The canonical joint
MPCS suite passes129unit tests plus3integration tests, with1pre-existing ignored
test. The final integrated mprove suite passes112tests (78library and34integration),
with0failures. Its first run's77/78failure exposed an omitted canonical
preprocessing-table dependency; that exact source repair and both traces are
retained. All native test processes have completed.

The standalone Fibonacci queue's1434428bytes and the integrated3727688bytes
are size costs. This patch supplies no paper-speed or proof-size gain. The tape
support repair, whole-system interactive/NI composition, execution-budget and
independent acceptance obligations remain with their owners. Existing manifest
security_bits=0 and the unresolved historical dispute remain unchanged.


## Conditional discharge argument

Assign ranks3to ShiftOut,2to register/RAM values,1to Pc/Fetch/RamWa/state,
with direct/auxiliary/key sources at rank0. A Shift consumer returns only Rs1v
and Fetch claims. A value consumer and its mandatory CPU-address links return
only Fetch or rank0claims. Shout, state and RamWa return rank0claims. Thus every
virtual edge strictly decreases rank and a well-formed complete queue terminates.
The verifier owns the initial request list, takes exactly one proof per popped
virtual request, and refuses missing or unused proofs. It never turns a direct
claim into an accepted fact; every direct claim reaches the PCS boundary.

Condition on the local reduction soundness events and the canonical PCS's
binding/extraction premises. If any initial claim is false but all authenticated
terminal claims are true, choose the last false request on a decreasing-rank
path. Its verifier-checked local reduction accepted a false input with true
residuals, contradicting its conditioned local soundness event. Therefore the
composed public-coin error is bounded by the sum of every executed local
reduction error plus the terminal PCS errors. Exact-one, address linkage and
static-key claims are mandatory children in this statement, not assumed source
checks. The live count is1059queue steps for the recorded integrated proof;
it must be recomputed for other layouts/stage request inventories.

This argument explains complete *claim discharge* under explicit premises. It
does not supply those protocols' full knowledge extractors or a theorem turning
the actual nested SHA-256 transcript into a ROM/QROM argument. Those missing
premises prevent a complete security certificate and keep established bits0.
