# Mandatory C3 repair checkpoint

Code implemented against PCS 481cfe8247d2b87d184fdf7ccbdd5fab9b45e6e9 (local cherry-pick 918232b). Source owner edits exclusively c3.rs.

Build command: env -u RUSTC_WRAPPER PATH=/home/agent/.cargo/bin:/usr/local/bin:/usr/bin:/bin CARGO_HOME=/home/agent/.cargo RUSTUP_HOME=/home/agent/.rustup cargo build --release --offline --locked

Build exit101: missing memwire::build_twist_aux. Selfcheck same environment exit1: PASS0 FAIL2 SKIP0 because build fails and CLIs do not exist. Honest/adversarial CLI pending; no pass claimed. Original ambient RUSTC_WRAPPER=sccache could not execute because sccache is absent; disabling it fixed the environment failure. rustc1.90.0 installed locally; original full sources and all three skills preserved byte-for-byte.

Needed pure API: pub fn build_twist_aux(trace: &mmem::twist::TwistTrace, params: &TwistStageParams) -> Vec<(u32, msumcheck::BitTab)>. Shared with twist_stage_prove. Exactly comp_bits per read/write sequence and chunk with existing code numbering, followed by inc_bits. Size memory owner exclusive. See own Knowledge algebra-repair page.

Next: import owning helper commit, build/selfcheck/honestCLI and key/input/output/cmG/header probes; prefix test covers all VK bytes, all input/output/commitment bytes and header geometry. Root full hidden gate and full F256 lift pending; no tuning promotion, c309bb08b9af unresolved.
