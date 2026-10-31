# Mandatory C3 repair checkpoint

Code implemented against PCS 481cfe8247d2b87d184fdf7ccbdd5fab9b45e6e9 (local cherry-pick 918232b). Source owner edits exclusively c3.rs.

Build command: env -u RUSTC_WRAPPER PATH=/home/agent/.cargo/bin:/usr/local/bin:/usr/bin:/bin CARGO_HOME=/home/agent/.cargo RUSTUP_HOME=/home/agent/.rustup cargo build --release --offline --locked

Build exit101: missing memwire::build_twist_aux. Selfcheck same environment exit1: PASS0 FAIL2 SKIP0 because build fails and CLIs do not exist. Honest/adversarial CLI pending; no pass claimed. Original ambient RUSTC_WRAPPER=sccache could not execute because sccache is absent; disabling it fixed the environment failure. rustc1.90.0 installed locally; original full sources and all three skills preserved byte-for-byte.

Needed pure API: pub fn build_twist_aux(trace: &mmem::twist::TwistTrace, params: &TwistStageParams) -> Vec<(u32, msumcheck::BitTab)>. Shared with twist_stage_prove. Exactly comp_bits per read/write sequence and chunk with existing code numbering, followed by inc_bits. Size memory owner exclusive. See own Knowledge algebra-repair page.

Next: import owning helper commit, build/selfcheck/honestCLI and key/input/output/cmG/header probes; prefix test covers all VK bytes, all input/output/commitment bytes and header geometry. Root full hidden gate and full F256 lift pending; no tuning promotion, c309bb08b9af unresolved.

## Latest actual state

Owned c3 implementation d311d445a48eaeff29d26520b190848a7e134edd; tests/harness8847c60 and27d3e2c. PCS code481cfe8 and tests d6ce20b imported as918232b/87c28a7. Branch runs/magnetar-rust-sandbox-20261031f/sandbox-5fd2e91eeaea; all pushes use configured discovery ref.

Prefix binds canonical VK, actual S/rate/packing, all derived schedules/bases/component geometry, exact input32/fulloutput/canonicalheader/output-derivedlog_l2/onecm_G before VS. Identical replay and verifier prefix. No dryrun or secondcommitment. Direct/aux data are challenge-free. All point/value adapters use shared memory field alias; no lowlimb embedding on the pending active F256 seam. Pure helper patch is an artifact only; applying it remains size/root-owned.

Concrete pending command: bash artifacts/prover-rate/algebra/repair-check.sh (with cargo onPATH). Current compiler E0425 on memwire::build_twist_aux; selfcheck PASS0FAIL2SKIP0; prefix test stops at same library compile error. Native honest/rejection and full hidden verdict remain UNKNOWN. New logs reproduce original dependency, not new failures. Proposed helper patch passes git apply --check. No authorized self-contained way to supply that symbol without editing a size-owned source file; do not silently relax ownership.

Next useful action: size/root imports minimal helper artifact, then rerun the exact script and preserve native honest/identity-rebound/keyroots/input/output/cmG/header receipts. No performance profile rerun was done. All initial audit artifacts remain retained.
