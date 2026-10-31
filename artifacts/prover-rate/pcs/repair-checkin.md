# PCS mandatory repair check-in

2026-10-31. Passing PCS code/test checkpoint d6ce20b9ce6c12d7468d78ffab8ceeaa4937db31. First code481cfe8247d2b87d184fdf7ccbdd5fab9b45e6e9 published within3minutes of continuation. Retained52cac9c preserved. Branch runs/magnetar-rust-sandbox-20261031f/sandbox-eac4f591968b; configured push refs/disco/magnetar-rust-sandbox-20261031f/sandbox-eac4f591968b; no heads/tags push.

Production diff exclusively crates/mprove/src/pcs.rs. prepare_pcs borrows WitnessBits and consumes deterministic extras, with no transcript/claims inputs; owns one packed G, committed EncodedMatrix, MosaicLayout, codes/lengths and LigeritoParams. Public cm_g. open_prepared_pcs consumes state, maps claims and opens with same G/matrix; no cm absorption or second top-level commitment. verify_pcs_after_commit existing args, skips cm absorption. Old wrappers compatible. ROM/RAM0 APIs unchanged. Full API/source and evidence exported through Knowledge pcs-repaircheckin and crates/mprove/src/pcs.rs.md.

`env PATH=/nix/profile/bin:/usr/local/bin:/usr/bin:/bin bash artifacts/prover-rate/pcs/repair-check.sh` => PCS_REPAIR_CHECKS_PASS. Offline locked release build passed;5PCS tests passed0failed in0.85s; CLI selfcheck14pass0fail0skip (includes17byteflips/wrongoutput/crosskey/jail). G matches independent byte-table oracle; matrix root matches cm; full-F256 claims after early VS open/verify; changed/omitted root, changed claims, duplicate root absorb reject; explicit/wrapped opening bytes and terminal transcript match; deterministic roots repeat and witness-bit mutation changes root. Five degraded structural controls rejected. Source guard is not a theorem and these checks are not root hidden acceptance.

Shared envelope remains broken: n35/n36 row domains2^32/2^33 truncate to u32zero and abort at challenge_u32. Current-source public verifier probe reproduced; n34returnsfalse. QROM/FS loss theorem and total120-bit closure remain unestablished, c309bb08b9af unresolved, no speedup claim or tuning promotion.

C3 integration dependency (owner receipt, not a local integrated build): d311d445a48eaeff29d26520b190848a7e134edd on resumed algebra branch sandbox-5fd2e91eeaea imports exact PCS API but fails `cargo build --release --offline --locked` with E0425: cannot find function build_twist_aux in module memwire. Required owner API:

```rust
pub fn build_twist_aux(trace: &mmem::twist::TwistTrace, params: &TwistStageParams) -> Vec<(u32, msumcheck::BitTab)>;
```

Pure helper shared with twist_stage_prove; read/write component bit tables and increment bits, no transcript/challenges. Owner's exact patch is artifacts/prover-rate/algebra/twist-aux-helper.patch at8847c608ed408a60af353a5655837ff7b51b7172. Next useful check: import owning helper and C3 commits; run build/selfcheck and actual ELF CLI with coordinated key/public identity rebound, input/output/cm/header tamper and source-order/first-challenge tests. Complete C3 commitment-before-challenges closure remains pending. No forbidden module edits made.

Hardware i9-9900K,8onlineCPU,8CPU cgroupquota,16GiB; rustc1.99.1; both thread envs8. No complete trueT20 repair measurement, continuous stageRSS, exactstageCPU, paperhost comparison or full hidden verdict inferred. New mounts copied byte-for-byte to repair-mounts with hashes in repair-provenance.json. Skill logger invocation unavailable exit127; skill method itself applied and recorded in repair-method.md. No descendants or settings changes.
