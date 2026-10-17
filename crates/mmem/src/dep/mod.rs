// Local development stubs carrying the ARCHITECTURE.md names, until the core lead's
// mfield / mpoly / msumcheck land on main. Swap plan (sync): replace
//   dep::field   -> mfield   (K, add, mul, inv, frobenius, from_bool)
//   dep::mle     -> mpoly    (eq, eq_table, eval_mle, fold; lt_mle stays here or moves)
//   dep::sumcheck-> msumcheck (SumcheckBuilder shape: products of folded factors)
//   dep::ChallengeSource -> mhash::Transcript (absorb_field/challenge_field semantics)
// Do not grow these into forks: naive reference implementations only.

pub mod field;
pub mod mle;
pub mod sumcheck;
pub mod transcript;

pub use field::{add, frobenius, from_bool, inv, mul, K, ONE, ZERO};
pub use transcript::ChallengeSource;
pub use sumcheck::{Factor, Product, SumcheckInstance, SumcheckProof};
