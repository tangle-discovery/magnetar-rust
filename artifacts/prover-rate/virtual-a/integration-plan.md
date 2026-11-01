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

Exact residual interface to totalpcs-a: `Vec<mpoly::VirtualClaim>` with canonical
`PolyId`, F256 point and F256 value; component geometry is `point.len()`, order is
the component's canonical LSB-first table order. Existing numeric auxiliary codes
can overlap across different geometries; preserve current `(code, log_len)`
resolution until the shared registry owner resolves it. No new primitive or
commitment API is introduced. `TwistResiduals.pcs` contains only existing OH/Inc
auxiliaries, and `ram0` uses the existing key commitment. `addresses` contains
verified ordinary address-bit values at the *initial fresh bit-binding cycle
point*, not the later terminal sumcheck point. These remain required obligations
against CPU effective addresses/ports. No API here silently marks them complete.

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
