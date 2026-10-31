# State continuity to PCS mapping review

Root source1de9f93a538baecb5e50b6c9f39d02a7f3a5dced; blobc25cf9548a7b2e1ce2a081521f7ea0ac3febd3ba; exact copied bytes SHA25685ca2852442fd37ea8d14ab5d72db06f8932f0c2d2c9a63bd008ec23d13db5f1. Audited copy is under this artifact prefix; no production continuity/C3/memory file was edited. PCS source remains d6ce20b/ SHA2561f6cd4b1c97e9d5cae17a8c8e4456c146eac347a25c1cb6d36b6c1c29d0a7969.

The root module returns each component point in cycle-first order: input claim [row,column], output claim [sumcheck_output_point,column]. PCS build_g_direct places each segment bit at block_start+(cycle<<log_column_width)+column. Therefore its component polynomial uses LSB-first coordinates [column,cycle]. open_prepared_pcs stage claims retain their supplied point unchanged. Sending the two raw continuity claims as stage claims is wrong. This differs from vs_claims_to_components, which already converts VS cycle-first points.

For supported a_rom1..30, width=a_rom+33 is34..63. StateIn and StateOut are pinned to unique64-column components, log_column_width6, including zero padding. Width passed to the continuity argument must be the logical width, not64. C3 should extract each row's exact logical StateIn/Out columns into low-first words, keep honest padding zero to match the word embedding, and use initial=(vk.entry_micro_pc as u128), whose higher halt/retired bits are zero. Trace emission confirms low a_rom pc bits, halted at a_rom, and pre-retired32bits at a_rom+1. The initial must come from the checked trusted VK, not a proof-provided word or first witness row. This review has not independently established malicious-padding constraints; its fixtures use zero padding and the PCS evaluations cover all64 allocated columns.

Exact C3 adapter, on both proving and verification outputs of continuity::{prove,verify}:

```rust
// p must have log_t + ceil(log2(a_rom+33)) coordinates (6 column vars here).
// Keep every F256 coordinate and value. Apply to both StateIn and StateOut.
let point_for_pcs = [p[log_t..].to_vec(), p[..log_t].to_vec()].concat();
stage_claims.push((code, point_for_pcs, value));
```

Check dimensions and codes before slicing. Do not apply this permutation globally to existing stage claims; they already use their own PCS component order. No PCS API/source change is needed. Keep the existing StateStageProof and its binding of each row's transition semantics; the new adjacent-cycle argument supplements it. The C3 owner should put both proofs in the new canonical state_section envelope, parse both completely, derive width/initial/logT identically from trusted/public statement data, and append the two adapted authenticated component claims to the SAME preparedG opening. This review does not prescribe an unchecked alternate codec or replace the old state proof.

Native rerun from repo root:

```bash
env PATH=/nix/profile/bin:/usr/local/bin:/usr/bin:/bin bash artifacts/prover-rate/pcs/continuity-mapping.sh
```

Observed stdout: STATE_CONTINUITY_PCS_MAPPING_PASS cases=30 component_claims=60 unadapted_mismatches=50 full_prepared_open=1 unadapted_verifier_rejected=1 width=a_rom+33 initial=trusted_entry_only.

Coverage: a_rom={1,3,6,17,30},logT={0,1,2,5,6,7}; both input/output claims; full-F256 points and roundtrip codec; exact root prove/verify agree. All60 adapted claims equal independent MLE evaluations of the corresponding packedG component bits. All50 claims with nonempty cycle coordinates differ when raw points are misinterpreted in PCS order; the10 logT0 points are naturally unchanged. A complete normal-release prepare/open/verify run discharges both mapped continuity claims with honest oracle base-component claims, has identical terminal transcripts, and rejects using the raw points in the verifier. Chains in this audit are synthetic continuity fixtures, not legal RV64I execution claims. The root module copy is compiled as an audit artifact against shared release libraries, not integrated as another production implementation.

This is an independently rerunnable interface/mapping check, not a proof of the claimed conditional error bound or C3 end-to-end soundness. Full C3 integration, preserved StateStageProof/new envelope tests, memoryF256 assembly, trusted initial binding and root hidden gate remain necessary. QROM/FS theorem/loss, n35/n36 sampler abort and c309bb08b9af remain open. No tuning or performance claim.
