# Upstream integration contract — not a closure claim

virtual_discharge=UNKNOWN; reason=consumer audit pending

`c3.rs` is upstream-root-only and remains byte-identical to the starting source.
The source premise is Magnetar revised 2026-10-15 §4.4 Definition7 (claimed
read/write values at a common point), §5.3 Construction2 (all virtual claims
consumed), and §5.5 Steps3–7 (only residual committed claims enter one PCS).

Current first repair supplies exact point-taking Twist and RouterShift paths in
the existing F256 implementation. Legacy functions retain their transcript and
wire behavior. New Twist APIs absorb a versioned incoming-point frame, preserve
I2/I3/I1, one-hotness/nonemptiness, bit binding, increment and initial-memory
identities, and return the actual fresh address-bit points to the composer.

The checked continuation also supplies `virtual_pullback::{prove,verify}_shout_claim`
for Pc/Fetch; `{prove,verify}_state_claim` for StateIn/StateOut from IncState and
trusted key entry; `{prove,verify}_ram_address_claim` for aligned RamWa; and
`{prove,verify}_twist_address_link` for every register/RAM effective address/port.
`{prove,verify}_shout_address` reuses the existing F256 refined collision plus
nonempty arguments against the same OHF component, with a bounded canonical
codec. These functions use the existing compact sumcheck, field, transcript,
codecs and polynomial helpers. They never call a PCS commitment/opening routine.

The address-link expressions handle ECALL a7/a0 read ports, WEFF-gated writes
(including rd=0->temporary32 and ECALL writes to a0), and LOAD/STORE addresses
from the R1CS-bound ALU SUM. Fetch columns remain Shout requests; Alu/Flags
columns remain direct residuals. This closes the *API omission* of address
obligations; native C3 still does not invoke these reductions.

Exact API to root:

```rust
memwire256::twist_stage_prove_at(tr, trace, params, ram_words, prior_codes, q, r_j)
    -> Result<TwistStageOut, String>;
virtual_discharge::verify_twist_values(tr, params, incoming_vs_claims, proof)
    -> Result<TwistResiduals, String>;
memwire_stages256::shift_stage_prove_at(tr, src, dst, lanes, n, r_o, r_j)
    -> Result<ShiftStageOut, String>;
virtual_discharge::verify_shift_output(tr, layout, incoming_vs_claim, proof)
    -> Result<Vec<mpoly::VirtualClaim>, String>;
```

VS inputs use `[rinst, local_column]`; Twist/Router existing output components
use `[local_column, rinst]`. `component_to_vs` rotates only that public ordering.
Do not truncate F256 points to F128. Incoming value, segment owner and point must
all match; proof echoes cannot select the requested instance. Repeat a consumer
for requests at different points rather than substituting fresh priors.

Exact residual interface to totalpcs-a: canonical `mpoly::VirtualClaim` plus
public location metadata when a direct segment is decomposed into subcubes:

```rust
virtual_discharge::LocatedClaim {
    claim: mpoly::VirtualClaim, // canonical PolyId / Vec<F256> / F256
    witness_subcube: Option<virtual_discharge::WitnessLocation {
        start: u64, log_columns: u32,
    }>,
}
virtual_discharge::CommittedGeometry {
    poly: mpoly::PolyId, variables: usize,
    witness_subcube: Option<virtual_discharge::WitnessLocation>,
}
```

`verify_twist_address_link` returns `Vec<LocatedClaim>`. Its location comes from
the public canonical Layout, never prover-chosen metadata. Other helpers return
canonical claims on unique pinned segments/auxiliaries; root can attach the
corresponding derived location when assembling the final queue. Direct VS
claims also need their original public segment-layout ordinal/location retained.
Do **not** infer source identity from `(code, point length)`: actual Alu has two
same-size subcubes. The first native real-trace check caught this ambiguity;
the corrected native check evaluates the exact located subcube. The current
PCS's first-matching stage resolver is inadequate for the new Alu requests.
Map each exact public location to its committed Mosaic component index, and
bind that mapping in the early statement geometry. No primitive is forked.
`check_located_final_residuals` rejects missing/incorrect locations and virtual
targets even if a supplied inventory contains them. The G builder must enforce
the same exclusion on actual component bytes before cmG.

The checked public geometry helpers now make this handoff concrete:

```rust
virtual_discharge::direct_witness_subcubes(&Layout) -> Vec<marith::layout::Subcube>;
virtual_discharge::direct_witness_geometry(&Layout) -> Vec<CommittedGeometry>;
virtual_discharge::partition_vs_claims(&Layout, &[VirtualClaim])
    -> Result<(Vec<LocatedClaim>, Vec<VirtualClaim>), String>;
virtual_discharge::resolve_final_residuals(&Layout, &[LocatedClaim], &[CommittedGeometry])
    -> Result<Vec<(usize, Vec<F256>, F256)>, String>;
```

The final tuple is the existing canonical Mosaic batch claim representation.
Root/totalpcs-a should add a lower seam accepting these already resolved claims
and reuse its existing batching/ring-switch/joint argument. The current
`pcs::total::reduce_witness` from02f274e still accepts old VS/stage claims and
must not feed new Alu claims through its first-match mapper. These signatures
are an interface proposal to that owner, not a claim that peer has integrated it.
Use `direct_witness_subcubes` identically in public component geometry,
`build_g_direct`/`g_components`, and verifier layouts; then append the existing
stage auxiliaries in their canonical order. The terminal inventory guard now
rejects a virtual component even if no claim targets it, including an empty
claim list. The real VS probe checks all selected direct subcubes against their
exact source data and preserves the source ordinal when splitting direct claims.

`TwistResiduals.pcs` contains only existing OH/Inc
auxiliaries, and `ram0` uses the existing key commitment. `addresses` contains
verified ordinary address-bit values at the *initial fresh bit-binding cycle
point*, not the later terminal sumcheck point. These remain required obligations
against CPU effective addresses/ports. No API here silently marks them complete.

The exact ordinary-claim convention is `[local_column, instance]` for witness
component residuals, `[instance, address]` for OHF, `[word_bit, initial_word]`
for RAM0, and `[ROM_row, ROM_column]` plus public zero-padding for ROM. Incoming
VS claims use `[instance, local_column]`; `component_to_vs` rotates only that
public order. The noninteractive transcript prefix must retain all program,
input, output, budget and key binding while accounting for the changed geometry.

Focused c3 patch sequence (apply only after remaining consumers are implemented):

1. Retain deterministic preparation, complete bound statement, budget, compact
   key and program-free verifier. Keep cmG before every challenge.
2. Partition VS claims by public segment owner. Direct claims enter the residual
   PCS queue. Virtual claims enter the corresponding exact point-taking consumer.
3. Use `twist_stage_prove_at` for shared VS register/RAM value points; verifier
   obtains `TwistResiduals` and sends `pcs`/`ram0` to the canonical total opening
   queue. Prove effective address/port linkage for **every** `addresses` entry.
4. Shift starts from VS ShiftOut, emits no ShiftOut PCS opening; feed its Rs1v
   request into Twist and its Fetch selector requests into Shout. Source §5.4
   alternatively permits an explicitly R1CS-bound direct shift-source copy; the
   current Rs1v segment must not simply be relabeled direct.
5. Supply claim-taking Shout for every Fetch/Pc/selector request, a consumer for
   RamWa, and state prefix/continuity discharge for StateIn/StateOut. Remove all
   such virtual components from both deterministic PCS geometry and G building.
   Their elimination must be enforced by the totalpcs boundary, not by omitting
   claims while their witness bytes remain committed.
6. Keep public boundary values and input/output/program binding. Route all final
   committed residuals, including ROM/RAM0, through totalpcs-a's one evaluation
   argument. No extra online commitment and no virtual component is admissible.
7. Before promotion, run the locked build, mspartan tests, native selfcheck,
   mutated VS claims/consumer mismatch probes, full residual discharge against
   actual committed sources and an independent root remeasurement. These new
   APIs alone do not repair the active C3 construction or establish120bits.

Current native diagnostic accepts nondegenerate register/RAM/shift traces and
rejects changes to values, cycle/column high limbs, consumer identity, duplicate
or missing claims, round/prior/echo data, auxiliary tables and initial memory.
Independent scorer uses frozen tabular stdout; missing/NaN/blank/report-only
canaries fail. Address obligations are verified against simulated addresses in
this diagnostic, **not against CPU constraints**. That distinction remains open.

The subsequent real-trace probe checks CPU address linkage on actual guest
witness columns and rejects changed address bits and changed round messages.
Its helper proofs remain unintegrated into C3. Full completeness/composition,
one total PCS argument, compact-key/program-free verification after integration,
and the end-to-end soundness theorem remain root acceptance dependencies.

Coupled compatibility check: `virtual-vs-probe` executes real Fibonacci,
hot-cell-increment and64-bit immediate-shift guests, proves/verifies the actual
dual-SIMD Virtual Spartan reduction, and feeds all11 emitted virtual point/value
instances into their owners. All33 honest instances pass source-table residual
checks; all33 changed values reject. ActualT128/32/2048,log_m13,F256. It sends no
commitments and does not claim terminal PCS authentication or C3 closure.

`c3-value-points.patch` is an unapplied, focused *intermediate* patch for root:
it wires existing Twist/Shift instances to VS points and checks values, using a
new transcript version. `git apply --check` passes. It has not been compiled or
executed because c3.rs is exclusively upstream-owned, and it intentionally does
not pretend to remove virtual components. Do not promote it as full discharge.
The complete next patch must serialize/verify the pullback and address-link
proof queues, drain all virtual requests, and invoke the located residual
boundary together with totalpcs-a's zero-virtual G geometry and total opening.

Conditional public-coin accounting for the new helpers: a single Pc/Fetch
pullback has per-variable degree2 over F256, hence sumcheck error at most
`2*(logT+logROM+[Fetch: logFetchWidth])/2^256`; state has at most
`2*(logT+logStateWidth)/2^256`; RamWa's three chunk products have at most
`2*(logT+9)/2^256`, conditional on the existing exact-one components. Each CPU
address link adds an independent `1/2^256` gamma compression term and at most
`5*logT/2^256` sumcheck error. Repeated requests require their full union count;
the actual integrated count is UNKNOWN. Existing one-hotness, PCS, transcript
and ROM/QROM reductions keep their separate obligations. These arithmetic
charges are not a120bit certificate; established security_bits stays0.
