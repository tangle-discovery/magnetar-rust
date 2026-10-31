# PCS implementation handoff

2026-10-31. Implemented and dynamically checked PCS ownership split; complete C3 integration remains blocked on another owner's missing pure helper. This is not a root result or a full soundness verdict.

Branch runs/magnetar-rust-sandbox-20261031f/sandbox-eac4f591968b. Configured publication refs/disco/magnetar-rust-sandbox-20261031f/sandbox-eac4f591968b only. Retained52cac9c preserved by merge; original sandbox-1edb9420cd73 ref intact. Code481cfe8247d2b87d184fdf7ccbdd5fab9b45e6e9; relation tests/final source d6ce20b9ce6c12d7468d78ffab8ceeaa4937db31; real CLI pre-integration negative control af532bddf709f569093b2da385cdf4ca9c4c0445; normal-release native API ae5b273bd35bb67b094fe8f49283a2ee7c92f790. No production edit outside pcs.rs. No tuning, primitive fork, scalar/C3 edit, descendant, heads/tags push or root submission.

pcs.rs SHA2561f6cd4b1c97e9d5cae17a8c8e4456c146eac347a25c1cb6d36b6c1c29d0a7969. Full source published as one fenced Knowledge page pages/magnetar-rust-sandbox/crates/mprove/src/pcs.rs.md; API/status pages/magnetar-rust-sandbox/work/prover-rate/pcs-repaircheckin.md. Source API:

```rust
pub struct PreparedPcs { pub cm_g: [u8; 32], /* private G/matrix/layout/codes/params */ }
pub fn prepare_pcs(w_bits: &mspartan::WitnessBits, a_rom: u32, log_t: u32, extra: Vec<(u32, ExtraTab)>) -> Result<PreparedPcs, String>;
pub fn open_prepared_pcs(prepared: PreparedPcs, vs_claims: &[mpoly::VirtualClaim], stage_claims: &[(u32, Vec<F256>, F256)], ts: &mut Transcript) -> Result<PcsProof, String>;
pub fn verify_pcs_after_commit(a_rom: u32, log_t: u32, extra: &[(u32, usize)], vs_claims: &[mpoly::VirtualClaim], stage_claims: &[(u32, Vec<F256>, F256)], proof: &PcsProof, ts: &mut Transcript) -> Result<(), String>;
```

prepare has no claims/transcript; commits once. Open consumes exactly that G/EncodedMatrix and absorbs claims but no commitment. verify_after_commit likewise skips commitment absorption. Original prove_pcs/verify_pcs signatures and ROM/RAM0 APIs retained. Standalone wrappers prepare/absorb/open and absorb/verify. C3 caller must absorb public cm_g before its first challenge; PCS API cannot enforce this caller ordering by itself.

## Executed checks

From repo root, toolchain on PATH:

```bash
env PATH=/nix/profile/bin:/usr/local/bin:/usr/bin:/bin bash artifacts/prover-rate/pcs/repair-check.sh
env PATH=/nix/profile/bin:/usr/local/bin:/usr/bin:/bin bash artifacts/prover-rate/pcs/repair-native.sh
python3 artifacts/prover-rate/pcs/repair-binding-probe.py --phase baseline
env PATH=/nix/profile/bin:/usr/local/bin:/usr/bin:/bin bash artifacts/prover-rate/pcs/run-audit.sh
python3 artifacts/prover-rate/pcs/probe-envelope.py
```

Observed: PCS_REPAIR_CHECKS_PASS;5PCS tests pass,0fail; release offline locked build passes; selfcheck14pass0fail0skip including17byteflips/wrongoutput/crosskey/jail. Independent component oracle covers Bytes/Packed/Ohf extras. Explicit and wrapper bytes/terminal transcripts match. Real postcommit VS/stage points use F256; changed/omitted root, changed claim, duplicate absorption reject. Structural guard passes delivered source and rejects5degraded sources, not a soundness theorem.

Normal release API instrument (no cfg(test)) prints PCS_RELEASE_API_PASS real_fibonacci early_vs=1 normal_release_library=1 negatives=4 log_t=7 pcs_bytes=207884 cm_g=c14f6574e5b39690114bf0323ea95dbb9b9409382736c8d9942e6a6a893234de. BinarySHA2565488f891e5e3c11c2ca3405e1e0971335d19d367ea6cccf8ecdd0df2eb15eabb.207884B is a base-witness PCS section, not a C3 whole proof or size gain. Actual-ELF preintegration CLI honest verifies, but coordinated key/public program-identity rebound still accepts because C3 has not imported early binding; prints PREINTEGRATION_GAP_REPRODUCED identity_rebound_accepted PCS_split_is_not_C3_closure. Explicit baseline phase, not repaired acceptance. Repaired phase of same instrument requires that rebound and input/output/cm/header mutations reject. Receipt binds source/binaries/guest/seed/proof/key, argv and process CPU/wall; timings are not throughput claims.

Current public verifier envelope probe: n34 returnsfalse; n35/n36 abort because2^32/2^33 rows truncate to u32zero, challenge_u32 asserts n>=1. Output ENVELOPE_REPRODUCED n34_returns_false n35_n36_abort_u32_domain. Root/engine repair still required. QROM/FS theorem/loss, total120-bit closure, virtual discharge/continuity, c309bb08b9af, external references and full hidden acceptance remain unresolved.

## Exact integration need

C3 owner d311d445a48eaeff29d26520b190848a7e134edd, with tests through27d3e2c, already imports PCS API and binds canonicalVK+actualPCSschedule/input/output/header/log_l2/cm before VS/memory. Its reported build failure is E0425 missing memwire::build_twist_aux, at cargo build --release --offline --locked. This worker did not import a known uncompilable C3 change into the passing PCS branch. Pure helper source belongs to size; requested signature build_twist_aux(&TwistTrace,&TwistStageParams)->Vec<(u32,msumcheck::BitTab)>. Existing owner patch at8847c608ed408a60af353a5655837ff7b51b7172:artifacts/prover-rate/algebra/twist-aux-helper.patch, not applied here. No sample/replay/secondcommit workaround.

Next useful action: owning size/root applies and commits shared helper used by twist_stage_prove; import helper and C3 refs, run offline build, C3 prefix/auxiliary/order tests, actual ELF native repaired CLI phase and full selfcheck. Parent lead separately validated PCS split at78e172c. Mandatory full C3/native adversarial gate has not run here and is not waived.

Hardware i9-9900K,8onlineCPU,8CPUcgroupquota,16GiB; rustc1.99.1,threads8+8. Earlier audit used1.91.1, no cross-machine/compiler speed claim. Exact input/skill/profile byte mounts retained under repair-mounts and hashes in repair-provenance.json; no descendant resource paths introduced. Knowledge exports source/scripts/logs/receipts under owned pages prefix. Original audit and failure receipts retained.
