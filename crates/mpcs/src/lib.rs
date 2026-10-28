//! mpcs — MosaicPCS / Ligerito polynomial commitment layer.
//!
//! Modules (design docs/pcs-design.md):
//! - [`tower`]: Artin–Schreier tower basis for the RS domains (§1).
//! - [`rs`]: additive FFT, rate-1/4 extension, Lagrange rows (§2).
//! - [`commit`]: Ligerito matrix commitment (§3).
//! - [`evalarg`]: the evaluation argument prover/verifier (§4).
//! - [`bench`]: commit/open/verify timing helpers (bin `ligbench`).
//! - [`mosaic`], [`ringswitch`], [`params`]: mosaic layer, ring switching and
//!   the soundness-modeled parameter schedule (owned by worker 3).
//!
//! # Consumer guide (for mprove protocol assembly)
//!
//! One witness commitment per proof, openings in this exact order on ONE
//! transcript (`tr`), with the statement (cm_G, claims) absorbed by the caller
//! first:
//!
//! 1. `commit::commit(&p_g, &params::params_for_log_len(n)) -> ([u8;32], _)`
//!    where `p_g` is the packed witness (ringswitch::pack_bits of the G bits).
//! 2. Component claims `(i, r_i, v_i)`: `mosaic::prove_batch(&mut tr, ..) ->
//!    BatchOutput{r_G, v_G, round_msgs}`; verifier: `mosaic::verify_batch`.
//! 3. `ringswitch::prove_ringswitch_with_rho(&mut tr, &g_bits, &r_G, v_G) ->
//!    (proof, rho)`; verifier: `ringswitch::check_ringswitch -> (rho, v*)`.
//! 4. `evalarg::LigeritoProver::new(params, p_g).open(&mut tr, &rho, v*)`;
//!    verifier: `evalarg::verify(&params, &cm, &rho, v*, &proof, &mut tr)`.
//!
//! Preprocess commitments (M3): `preprocess::commit_rom` / `commit_ram0`
//! produce the vk fields; ROM column openings ride the same mosaic flow via
//! `preprocess::open_rom_columns` / `verify_rom_opening`; RAM0 claims are
//! K-valued and open directly with step 4. Full worked examples:
//! `tests/mosaic_pcs_e2e.rs` and the tests in `preprocess.rs`.
//! Parameters: `params::params_for_log_len(n)` (S=64, dims schedule,
//! soundness-modeled; see docs/SOUNDNESS.md rows 12-16 and the measured size
//! table — bytes per opening 82-93 KiB at n=12..17, +2.3% per trace doubling).

pub mod bench;
pub mod commit;
pub mod commitbench;
pub mod evalarg;
#[cfg(test)]
mod lagbench;
pub mod mosaic;
pub mod params;
pub mod preprocess;
pub mod prof;
pub mod ringswitch;
pub mod rs;
pub mod tower;
pub mod tensor_prof;
