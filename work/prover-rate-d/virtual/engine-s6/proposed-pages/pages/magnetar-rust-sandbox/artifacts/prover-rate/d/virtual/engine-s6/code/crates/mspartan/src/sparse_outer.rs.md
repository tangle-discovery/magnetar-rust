```rust
//! Sparse-outer engine for the Virtual-Spartan outer sum-check:
//! `sum_{(u,rho)} eq(tau,(u,rho)) * (Az(u,rho)*Bz(u,rho) + Cz(u,rho))`
//! with `Az = A z_u` NEVER materialized as block tables.
//!
//! Linearity identity: binding the table `rho -> (A z_u)(rho)` along any
//! cube axis equals `A` applied to `z` bound along the same axis, so the
//! engine streams only `z` and keeps the three sparse matrices
//! cache-resident (`nnz ~ 17k` at the v2 layout, ~m). Round polynomials
//! are bit-identical to [`msumcheck::R1csEqCheck`] on the same inputs and
//! challenge sequence (pinned by `sparse_outer_matches_dense`).
//!
//! Cube geometry (matches `simd.rs::block_tables`): block index
//! `i = rho * q + u` — instance coordinates are the LOW bits, so instance
//! rounds bind variable 0 first, then row rounds bind the rho axis. The eq
//! factor is held virtually as in `R1csEqCheck` (binding collapses to a
//! scalar); during the instance phase it factors as
//! `eq(u) * eq(rho)` — a per-instance scalar times ONE per-round rho-table.
//!
//! z SOURCES. `Src::Flat` holds the per-instance z table materialized
//! (`z_flat[u * m + y]`) and re-materializes half-size F256 tables on
//! every instance bind — q*m*16 B + q*m/2*32 B peaks (16 GiB + 16 GiB at
//! T=2^16, m=2^14), the shape that blew the 16 GiB cgroup cap at
//! vs:z_tables. Production (`Src::Lazy`) streams z from the bit-packed
//! witness + uniform (1,x) suffix via [`crate::zbits::ZLazy`]: instance
//! binds only append a challenge, and every round re-derives each pair's
//! two block rows from the bits (masked-XOR eq folds are exact, so every
//! z VALUE — and therefore every round polynomial — is bit-identical to
//! the Flat engine on the same witnesses; pinned by
//! `sparse_outer_lazy_matches_flat`).

use crate::packed_linear::PackedLinearRows;
use crate::r1cs::R1cs;
use crate::zbits::{WitnessBits, ZLazy};
use mfield::tower256::F256;
use mfield::K;
use msumcheck::vandermonde_pub;

/// Per-round profiling for the outer engine (env-gated, zero cost when
/// unset): prints phase, remaining cube length, and wall for every round
/// polynomial computation.
fn vsr_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var("MAGNETAR_VSR").is_ok())
}

/// z bit of instance `u` at column `c` (w bit at even columns, suffix bit
/// at odd ones) — the level-0 z domain.
#[inline]
fn zbit_at(view: &ZLazy<'_>, suffix_k: &[K], u: usize, c: usize) -> u8 {
    if c % 2 == 0 {
        view.bit(u, c / 2)
    } else {
        (suffix_k[c / 2].0 & 1) as u8
    }
}

/// [attack-sumcheck W2] TWO matvec values (instances u0, u1) at a row in
/// ONE pass: one entry load + branch serves both bit tests (the previous
/// form re-walked the entry range per instance). z is bit-valued at
/// level 0, so products are val or 0 — exact conditional adds.
#[inline]
fn lin_row_k2(
    ents: &[(u32, u32, K)],
    from: usize,
    to: usize,
    u0: usize,
    u1: usize,
    view: &ZLazy<'_>,
    suffix_k: &[K],
) -> (K, K) {
    let (mut a0, mut a1) = (K::ZERO, K::ZERO);
    for idx in from..to {
        let &(_, c, val) = &ents[idx];
        if zbit_at(view, suffix_k, u0, c as usize) == 1 {
            a0 = a0 + val;
        }
        if zbit_at(view, suffix_k, u1, c as usize) == 1 {
            a1 = a1 + val;
        }
    }
    (a0, a1)
}

/// [attack-sumcheck W2] TWO bit-matvec values (instances u0, u1) at a row
/// in one pass (one entry load/branch, two bit tests + parity XORs).
/// Values identical to calling the level-0 bool walk twice.
#[inline]
fn lin_bit2(
    ents: &[(u32, u32, K)],
    from: usize,
    to: usize,
    u0: usize,
    u1: usize,
    view: &ZLazy<'_>,
    suffix_k: &[K],
) -> (u8, u8) {
    let (mut b0, mut b1) = (0u8, 0u8);
    for idx in from..to {
        let &(_, c, val) = &ents[idx];
        if val.0 & 1 == 1 {
            if zbit_at(view, suffix_k, u0, c as usize) == 1 {
                b0 ^= 1;
            }
            if zbit_at(view, suffix_k, u1, c as usize) == 1 {
                b1 ^= 1;
            }
        }
    }
    (b0, b1)
}

/// One matvec value at a row over a folded F256 row: bool matrices add
/// the touched z entries; otherwise val (embedded K) times z — the generic
/// product (val,0)·(z.lo,z.hi) = (val·z.lo, val·z.hi), two K-muls instead
/// of four (bit-identical: the embedding is a ring homomorphism).
#[inline]
fn lin_row_f(
    ents: &[(u32, u32, K)],
    from: usize,
    to: usize,
    row: &[F256],
    suffix_f: &[F256],
    is_bool: bool,
) -> F256 {
    let mut acc = F256::ZERO;
    for idx in from..to {
        let &(_, c, val) = &ents[idx];
        let z = if c % 2 == 0 {
            row[(c >> 1) as usize]
        } else {
            suffix_f[(c >> 1) as usize]
        };
        if is_bool {
            acc = acc.add(z);
        } else {
            acc = F256 {
                lo: acc.lo.add(val.mul(z.lo)),
                hi: acc.hi.add(val.mul(z.hi)),
            };
        }
    }
    acc
}

/// Assemble the pair contribution from the three eq-weighted sums
/// G_i = sum_rho erho·h_i: g_t = G0 + t·G1 + t²·G2 with field-constant
/// t/t² (mul_small — char-2 squares: 2²=4, 3²=5), then scale by the eq
/// u-factors e_t. Bit-identical to accumulating erho·(ab_t + c_t) per rho
/// (h0 + t·h1 + t²·h2 = ab_t + c_t identically in the field).
#[inline]
fn pair_scaled_from_g(partials: &mut [F256], e0u: F256, e1u: F256, g0: F256, g1: F256, g2: F256) {
    let de = e0u.add(e1u);
    let e2 = e0u.add(de.mul_small(2));
    let e3 = e0u.add(de.mul_small(3));
    partials[0] = partials[0].add(e0u.mul(g0));
    partials[1] = partials[1].add(e1u.mul(g0.add(g1).add(g2)));
    partials[2] = partials[2].add(e2.mul(g0.add(g1.mul_small(2)).add(g2.mul_small(4))));
    partials[3] = partials[3].add(e3.mul(g0.add(g1.mul_small(3)).add(g2.mul_small(5))));
}

/// [attack-sumcheck W2] Per-engine walk parameters for the fused round:
/// one engine's matrices, CSR row starts, union rows, bool flags, and its
/// tau-derived eq tables (erho over rho, eu over the remaining instance
/// coords). Values produced are exactly the separate round's.
struct EngWalk<'a> {
    mats: [&'a [(u32, u32, K)]; 3],
    row_start: &'a [Vec<u32>; 3],
    union: &'a [u32],
    bool_mats: &'a [bool; 3],
    erho: &'a [F256],
    eu: &'a [F256],
}

/// [attack-sumcheck W2] eq-weighted fold of one block's instances into
/// `row` (the `accum` of the separate round, shared by both engines):
/// zero the row, then xor_row_into each of the block's 2^level instances
/// with its eq weight (zero weights skipped — values identical).
fn accum_blocks(
    view: &ZLazy<'_>,
    eqw: &[F256],
    level: usize,
    b0: usize,
    b1: usize,
    ra: &mut [F256],
    rb: &mut [F256],
) {
    let bs = 1usize << level;
    for (block, row) in [(b0, ra), (b1, rb)] {
        for slot in row.iter_mut() {
            *slot = F256::ZERO;
        }
        let u0 = block * bs;
        for i in 0..bs {
            let wgt = &eqw[i];
            if wgt.is_zero() {
                continue;
            }
            view.xor_row_into(u0 + i, wgt, row);
        }
    }
}

/// [attack-sumcheck W2] FUSED level-0 pair contribution for ONE engine:
/// single-pass u0/u1 bit walks (`lin_bit2` when every coefficient is 0/1,
/// `lin_row_k2` otherwise — same values as the separate engine's level-0
/// loop), then the same masked eq-weighted accumulation and pair scaling.
fn fused_pair_level0(
    partials: &mut [F256],
    w: &EngWalk<'_>,
    u0: usize,
    u1: usize,
    view: &ZLazy<'_>,
    suffix_k: &[K],
) {
    let all_bool = w.bool_mats.iter().all(|&b| b);
    let (mut g0, mut g1, mut g2) = (F256::ZERO, F256::ZERO, F256::ZERO);
    for &rho in w.union.iter() {
        let r = rho as usize;
        if all_bool {
            let (a0, a1) = lin_bit2(
                w.mats[0],
                w.row_start[0][r] as usize,
                w.row_start[0][r + 1] as usize,
                u0,
                u1,
                view,
                suffix_k,
            );
            let (b0, b1) = lin_bit2(
                w.mats[1],
                w.row_start[1][r] as usize,
                w.row_start[1][r + 1] as usize,
                u0,
                u1,
                view,
                suffix_k,
            );
            let (c0, c1) = lin_bit2(
                w.mats[2],
                w.row_start[2][r] as usize,
                w.row_start[2][r + 1] as usize,
                u0,
                u1,
                view,
                suffix_k,
            );
            let cx = (a0 ^ a1) & (b0 ^ b1);
            let h0 = (a0 & b0) ^ c0;
            let h1 = cx ^ (a0 & b0) ^ (a1 & b1) ^ c0 ^ c1;
            let h2 = cx;
            let er = w.erho[r];
            let m0 = 0u128.wrapping_sub(h0 as u128);
            let m1 = 0u128.wrapping_sub(h1 as u128);
            let m2 = 0u128.wrapping_sub(h2 as u128);
            g0 = F256 {
                lo: K(g0.lo.0 ^ (er.lo.0 & m0)),
                hi: K(g0.hi.0 ^ (er.hi.0 & m0)),
            };
            g1 = F256 {
                lo: K(g1.lo.0 ^ (er.lo.0 & m1)),
                hi: K(g1.hi.0 ^ (er.hi.0 & m1)),
            };
            g2 = F256 {
                lo: K(g2.lo.0 ^ (er.lo.0 & m2)),
                hi: K(g2.hi.0 ^ (er.hi.0 & m2)),
            };
        } else {
            let (a0, a1) = lin_row_k2(
                w.mats[0],
                w.row_start[0][r] as usize,
                w.row_start[0][r + 1] as usize,
                u0,
                u1,
                view,
                suffix_k,
            );
            let (b0, b1) = lin_row_k2(
                w.mats[1],
                w.row_start[1][r] as usize,
                w.row_start[1][r + 1] as usize,
                u0,
                u1,
                view,
                suffix_k,
            );
            let (c0, c1) = lin_row_k2(
                w.mats[2],
                w.row_start[2][r] as usize,
                w.row_start[2][r + 1] as usize,
                u0,
                u1,
                view,
                suffix_k,
            );
            let p0 = a0.mul(b0);
            let p1 = a1.mul(b1);
            let cx = a0.add(a1).mul(b0.add(b1));
            let h0 = p0.add(c0);
            let h1 = cx.add(p0).add(p1).add(c0).add(c1);
            let h2 = cx;
            let er = w.erho[r];
            g0 = F256 {
                lo: g0.lo.add(er.lo.mul(h0)),
                hi: g0.hi.add(er.hi.mul(h0)),
            };
            g1 = F256 {
                lo: g1.lo.add(er.lo.mul(h1)),
                hi: g1.hi.add(er.hi.mul(h1)),
            };
            g2 = F256 {
                lo: g2.lo.add(er.lo.mul(h2)),
                hi: g2.hi.add(er.hi.mul(h2)),
            };
        }
    }
    pair_scaled_from_g(
        partials,
        w.eu[2 * (u0 >> 1)],
        w.eu[2 * (u0 >> 1) + 1],
        g0,
        g1,
        g2,
    );
}

fn compiled_pair(
    out: &mut [F256],
    forms: &PackedLinearRows,
    view: &ZLazy<'_>,
    eqw: &[F256],
    pair: usize,
    erho: &[F256],
    eu: &[F256],
) {
    let first = 2 * pair * eqw.len();
    let second = first + eqw.len();
    let (mut g0, mut g1, mut g2) = (F256::ZERO, F256::ZERO, F256::ZERO);
    for (row, form) in &forms.rows {
        let [a0, b0, c0] = std::array::from_fn(|i| form[i].fold(view, first, eqw));
        let [a1, b1, c1] = std::array::from_fn(|i| form[i].fold(view, second, eqw));
        let p0 = a0.mul(b0);
        let p1 = a1.mul(b1);
        let cross = a0.add(a1).mul(b0.add(b1));
        g0 = g0.add(erho[*row].mul(p0.add(c0)));
        g1 = g1.add(erho[*row].mul(cross.add(p0).add(p1).add(c0).add(c1)));
        g2 = g2.add(erho[*row].mul(cross));
    }
    pair_scaled_from_g(out, eu[2 * pair], eu[2 * pair + 1], g0, g1, g2);
}

/// [attack-sumcheck W2] FUSED level>=1 pair contribution for ONE engine
/// over the SHARED materialized rows ra/rb: 6 `lin_row_f` walks +
/// Karatsuba + erho scaling per union row — the same values as the
/// separate engine's level>=1 loop on its own accum.
fn fused_pair_rows(
    partials: &mut [F256],
    w: &EngWalk<'_>,
    ra: &[F256],
    rb: &[F256],
    suffix_f: &[F256],
    u2: usize,
) {
    let (mut g0, mut g1, mut g2) = (F256::ZERO, F256::ZERO, F256::ZERO);
    for &rho in w.union.iter() {
        let r = rho as usize;
        let a0 = lin_row_f(
            w.mats[0],
            w.row_start[0][r] as usize,
            w.row_start[0][r + 1] as usize,
            ra,
            suffix_f,
            w.bool_mats[0],
        );
        let b0 = lin_row_f(
            w.mats[1],
            w.row_start[1][r] as usize,
            w.row_start[1][r + 1] as usize,
            ra,
            suffix_f,
            w.bool_mats[1],
        );
        let c0 = lin_row_f(
            w.mats[2],
            w.row_start[2][r] as usize,
            w.row_start[2][r + 1] as usize,
            ra,
            suffix_f,
            w.bool_mats[2],
        );
        let a1 = lin_row_f(
            w.mats[0],
            w.row_start[0][r] as usize,
            w.row_start[0][r + 1] as usize,
            rb,
            suffix_f,
            w.bool_mats[0],
        );
        let b1 = lin_row_f(
            w.mats[1],
            w.row_start[1][r] as usize,
            w.row_start[1][r + 1] as usize,
            rb,
            suffix_f,
            w.bool_mats[1],
        );
        let c1 = lin_row_f(
            w.mats[2],
            w.row_start[2][r] as usize,
            w.row_start[2][r + 1] as usize,
            rb,
            suffix_f,
            w.bool_mats[2],
        );
        let p0 = a0.mul(b0);
        let p1 = a1.mul(b1);
        let cx = a0.add(a1).mul(b0.add(b1));
        let h0 = p0.add(c0);
        let h1 = cx.add(p0).add(p1).add(c0).add(c1);
        let h2 = cx;
        let er = w.erho[r];
        g0 = g0.add(er.mul(h0));
        g1 = g1.add(er.mul(h1));
        g2 = g2.add(er.mul(h2));
    }
    pair_scaled_from_g(partials, w.eu[2 * u2], w.eu[2 * u2 + 1], g0, g1, g2);
}

/// Per-pair round-polynomial contribution, Karatsuba form (see
/// `instance_round`): 3 full muls per entry (p0, p1, cx) + t-scalar
/// smalls, the eq u-scalars applied once per pair. Values are exactly
/// Σ_rho e_t·erho·(Az_t·Bz_t + Cz_t) for t = 0..3 — bit-identical to the
/// per-rho-scaled loop by char-2 distributivity.
#[inline]
fn acc_pair_scaled(
    partials: &mut [F256],
    erho: &[F256],
    e0u: F256,
    e1u: F256,
    a0v: &[F256],
    b0v: &[F256],
    c0v: &[F256],
    a1v: &[F256],
    b1v: &[F256],
    c1v: &[F256],
) {
    let de = e0u.add(e1u);
    let e2 = e0u.add(de.mul_small(2));
    let e3 = e0u.add(de.mul_small(3));
    let mut g = [F256::ZERO; 4];
    for rho in 0..erho.len() {
        let er = erho[rho];
        let a0 = a0v[rho];
        let a1 = a1v[rho];
        let b0 = b0v[rho];
        let b1 = b1v[rho];
        let c0 = c0v[rho];
        let c1 = c1v[rho];
        let p0 = a0.mul(b0);
        let p1 = a1.mul(b1);
        let cx = a0.add(a1).mul(b0.add(b1));
        let d = cx.add(p0).add(p1); // = a0*b1 + a1*b0
                                    // ab_t = p0 + t*d + t^2*cx with FIELD squares: 2^2 = 4, 3^2 = 5
                                    // (char 2: (1+x)^2 = 1 + x^2) — all t-scalars are mul_small.
        let ab2 = p0.add(d.mul_small(2)).add(cx.mul_small(4));
        let ab3 = p0.add(d.mul_small(3)).add(cx.mul_small(5));
        let dcc = c0.add(c1);
        let c2 = c0.add(dcc.mul_small(2));
        let c3 = c0.add(dcc.mul_small(3));
        g[0] = g[0].add(er.mul(p0.add(c0)));
        g[1] = g[1].add(er.mul(p1.add(c1)));
        g[2] = g[2].add(er.mul(ab2.add(c2)));
        g[3] = g[3].add(er.mul(ab3.add(c3)));
    }
    partials[0] = partials[0].add(e0u.mul(g[0]));
    partials[1] = partials[1].add(e1u.mul(g[1]));
    partials[2] = partials[2].add(e2.mul(g[2]));
    partials[3] = partials[3].add(e3.mul(g[3]));
}

/// z source for the engine.
enum Src<'a> {
    /// Materialized per-instance z (`z_flat[u * m + y]`, the base
    /// z_tables) — reference/test path; binds fold the arrays in place.
    Flat {
        /// Round-1 K view (emptied by the first bind).
        z0: Vec<K>,
        /// Folded F256 view after the first bind.
        z: Vec<F256>,
    },
    /// Streaming z over the bit-packed W + uniform (1,x) suffix. Binds
    /// append challenges; rounds materialize chunk-by-chunk from the bits.
    Lazy(ZLazy<'a>),
}

/// Sparse-outer prover for one relation of the dual pair.
pub struct SparseOuter<'a> {
    base: R1cs,
    src: Src<'a>,
    /// Row-phase tables az/bz/cz over the remaining rho cube (built at the
    /// phase boundary as A·z_fold, then bound in place).
    row: Option<[Vec<F256>; 3]>,
    /// The fully instance-folded z row at the phase boundary (the inner
    /// sum-check's z_fold — virtual.rs takes it via `take_folded_z`).
    z_fold_cache: Option<Vec<F256>>,
    tau: Vec<F256>,
    scalar: F256,
    threads: usize,
    /// Per-matrix flag: every coefficient is 0/1 (detected once). The
    /// matvec for such matrices accumulates by masked XOR — multiplication
    /// by 0/1 is exact masking, so values are bit-identical.
    bool_mats: [bool; 3],
    /// Per-matrix CSR row starts into `entries` (len m+1; entries are
    /// sorted by (row, col), so `[row_start[k][r], row_start[k][r+1])` is
    /// row r's entry range — empty for rows without entries). Built once;
    /// the lazy instance rounds consume rows on demand instead of
    /// materializing m-length matvec scratch per pair.
    row_start: [Vec<u32>; 3],
    /// Sorted union of rows with entries in ANY of the three matrices:
    /// the lazy instance rounds iterate exactly these rows (all others
    /// contribute exact zeros to every round message).
    union_rows: Vec<u32>,
    // Only instance-phase summands proven identically zero on the whole
    // binary instance cube may be absent here. Matrices and row rounds
    // retain every original constraint.
    instance_rows: Vec<u32>,
    early_forms: Option<PackedLinearRows>,
}

impl<'a> SparseOuter<'a> {
    /// `z_flat[u * m + y]` per instance (the base z_tables), the base R1CS
    /// (cloned), and the eq point tau (instance coordinates first).
    pub fn new(z_flat: Vec<K>, base: &R1cs, log_q: usize, tau: Vec<F256>) -> Self {
        let m = base.m();
        assert_eq!(z_flat.len(), (1usize << log_q) * m);
        assert_eq!(tau.len(), log_q + base.log_m);
        Self::from_src(
            Src::Flat {
                z0: z_flat,
                z: Vec::new(),
            },
            base,
            tau,
        )
    }

    /// Streaming source: bit-packed witness rows + the uniform (1, x)
    /// suffix (`base.one_x_table(x)`, length m/2). z is never
    /// materialized per instance — see the module docs.
    pub fn new_lazy(
        w: &'a WitnessBits,
        suffix: Vec<K>,
        base: &R1cs,
        log_q: usize,
        tau: Vec<F256>,
    ) -> Self {
        assert_eq!(w.rows(), 1usize << log_q);
        assert_eq!(w.w_vars(), base.w_vars);
        assert_eq!(suffix.len(), base.w_vars);
        assert_eq!(tau.len(), log_q + base.log_m);
        Self::from_src(Src::Lazy(ZLazy::new(w, suffix, log_q)), base, tau)
    }

    fn from_src(src: Src<'a>, base: &R1cs, tau: Vec<F256>) -> Self {
        let bool_mats = [
            base.a.entries.iter().all(|&(_, _, v)| v.0 & !1u128 == 0),
            base.b.entries.iter().all(|&(_, _, v)| v.0 & !1u128 == 0),
            base.c.entries.iter().all(|&(_, _, v)| v.0 & !1u128 == 0),
        ];
        // CSR row starts per matrix (entries sorted by (row, col)) and the
        // union of rows with entries anywhere — see the field docs.
        let m = base.m();
        let mk_csr = |ents: &[(u32, u32, K)]| -> Vec<u32> {
            let mut starts = vec![0u32; m + 1];
            let mut idx = 0usize;
            for r in 0..m {
                starts[r] = idx as u32;
                while idx < ents.len() && ents[idx].0 == r as u32 {
                    idx += 1;
                }
            }
            starts[m] = idx as u32;
            starts
        };
        let row_start = [
            mk_csr(&base.a.entries),
            mk_csr(&base.b.entries),
            mk_csr(&base.c.entries),
        ];
        let union_rows: Vec<u32> = (0..m as u32)
            .filter(|&r| (0..3).any(|k| row_start[k][r as usize] < row_start[k][r as usize + 1]))
            .collect();
        if vsr_enabled() {
            eprintln!(
                "[vsr] engine m={} nnz={},{},{} bool={:?} tau_len={} union_rows={}",
                base.m(),
                base.a.entries.len(),
                base.b.entries.len(),
                base.c.entries.len(),
                bool_mats,
                tau.len(),
                union_rows.len(),
            );
        }
        let early_forms = match &src {
            Src::Lazy(view) => {
                PackedLinearRows::compile(base, &row_start, &union_rows, &bool_mats, view.suffix())
            }
            _ => None,
        };
        if vsr_enabled() {
            if let Some(forms) = &early_forms {
                let (rows, coefficients, dynamic) = forms.public_work_shape();
                eprintln!("[vsr] packed-K plan rows={rows} scalar_coefficients={coefficients} dynamic_field_forms={dynamic}");
            }
        }
        let instance_rows = union_rows.clone();
        SparseOuter {
            instance_rows,
            early_forms,
            base: base.clone(),
            src,
            row: None,
            z_fold_cache: None,
            tau,
            scalar: F256::ONE,
            threads: 1,
            bool_mats,
            row_start,
            union_rows,
        }
    }

    pub fn with_threads(mut self, threads: usize) -> Self {
        self.threads = threads.max(1);
        self
    }

    fn cur_len(&self) -> usize {
        if let Some([a, _, _]) = &self.row {
            a.len()
        } else {
            match &self.src {
                Src::Flat { z0, z } => z.len() + z0.len(),
                Src::Lazy(v) => v.blocks() * self.base.m(),
            }
        }
    }

    pub fn num_rounds(&self) -> usize {
        self.cur_len().trailing_zeros() as usize
    }

    pub fn eq_scalar(&self) -> F256 {
        self.scalar
    }

    /// The fully instance-folded z row, cached at the instance->row phase
    /// boundary (consumed by virtual_spartan_prove's inner sum-check).
    pub fn take_folded_z(&mut self) -> Option<Vec<F256>> {
        self.z_fold_cache.take()
    }

    fn packed128_eligible(&self) -> bool {
        matches!(&self.src,Src::Lazy(v) if v.level()==0 && v.blocks()>1
            && v.suffix().iter().all(|x| x.0<=1))
            && self.bool_mats.iter().all(|&b| b)
    }

    /// First binary outer round,128 instances at a time. Sparse matrix
    /// products become XORs of128-bit column vectors; quadratic residuals
    /// become AND/XOR masks on64 pairs. Public eq weights remain F256.
    /// Accumulate rho weights into each selected pair BEFORE its instance
    /// weighting, so no new per-row F256 multiplication is introduced.
    /// Invalid assignments are handled identically: h0,h1,h2 are computed,
    /// never assumed zero. Scratch is O(witness_columns+matrix_rows+128), independent T.
    fn instance_round_packed128(&mut self) -> [F256; 4] {
        let engine: &Self = &*self;
        let view = match &engine.src {
            Src::Lazy(v) => v,
            _ => unreachable!(),
        };
        let q = view.blocks();
        let uk = q.trailing_zeros() as usize;
        let erho = engine.eq_rho_table(uk, engine.base.m());
        let eu = mpoly::eq_table256(&engine.tau[..uk]);
        let blocks = q.div_ceil(128);
        let threads = engine.threads.min(blocks.max(1));
        let chunk = blocks.div_ceil(threads);
        let mats = [
            &engine.base.a.entries,
            &engine.base.b.entries,
            &engine.base.c.entries,
        ];
        let mut partials: Vec<_> = (0..threads)
            .map(|_| ([F256::ZERO; 4], vec![31u8; engine.base.m()]))
            .collect();
        std::thread::scope(|scope| {
            for (worker, (result, flags)) in partials.iter_mut().enumerate() {
                let erho = &erho;
                let eu = &eu;
                let mats = &mats;
                scope.spawn(move || {
                    for block in worker * chunk..((worker + 1) * chunk).min(blocks) {
                        let first = block * 128;
                        let (columns, count) = view.packed_columns128(first);
                        let active = if count == 128 {
                            u128::MAX
                        } else {
                            (1u128 << count) - 1
                        };
                        let mut sums = [[F256::ZERO; 3]; 64];
                        for &rho in &engine.union_rows {
                            let row = rho as usize;
                            let mut images = [0u128; 3];
                            for mi in 0..3 {
                                for &(_, col, value) in &mats[mi][engine.row_start[mi][row] as usize
                                    ..engine.row_start[mi][row + 1] as usize]
                                {
                                    if value == K::ONE {
                                        images[mi] ^= if col & 1 == 0 {
                                            columns[(col >> 1) as usize]
                                        } else if view.suffix()[(col >> 1) as usize] == K::ONE {
                                            active
                                        } else {
                                            0
                                        };
                                    }
                                }
                            }
                            const EVEN: u128 = 0x55555555555555555555555555555555;
                            let [a, b, c] = images;
                            // Exact full-subcube audit, including every lane of
                            // every block. A constant factor plus zero residual
                            // makes this summand identically zero for ALL F256
                            // instance points, not merely the current challenge.
                            let state = u8::from(a == 0)
                                | (u8::from(a == active) << 1)
                                | (u8::from(b == 0) << 2)
                                | (u8::from(b == active) << 3)
                                | (u8::from(((a & b) ^ c) == 0) << 4);
                            flags[row] &= state;
                            let (a0, a1) = (a & EVEN, (a >> 1) & EVEN);
                            let (b0, b1) = (b & EVEN, (b >> 1) & EVEN);
                            let (c0, c1) = (c & EVEN, (c >> 1) & EVEN);
                            let cross = (a0 ^ a1) & (b0 ^ b1);
                            let h = [
                                (a0 & b0) ^ c0,
                                cross ^ (a0 & b0) ^ (a1 & b1) ^ c0 ^ c1,
                                cross,
                            ];
                            for (i, mut mask) in h.into_iter().enumerate() {
                                while mask != 0 {
                                    let pair = mask.trailing_zeros() as usize / 2;
                                    sums[pair][i] = sums[pair][i].add(erho[row]);
                                    mask &= mask - 1;
                                }
                            }
                        }
                        for pair in 0..count / 2 {
                            let [g0, g1, g2] = sums[pair];
                            pair_scaled_from_g(
                                result,
                                eu[first + 2 * pair],
                                eu[first + 2 * pair + 1],
                                g0,
                                g1,
                                g2,
                            );
                        }
                    }
                });
            }
        });
        let mut result = [F256::ZERO; 4];
        let mut checked = vec![31u8; engine.base.m()];
        for (partial, flags) in partials {
            for i in 0..4 {
                result[i] = result[i].add(partial[i]);
            }
            for (state, block_state) in checked.iter_mut().zip(flags) {
                *state &= block_state;
            }
        }
        let active_rows = engine
            .union_rows
            .iter()
            .copied()
            .filter(|&row| {
                let state = checked[row as usize];
                !(state & 16 != 0 && state & 15 != 0)
            })
            .collect();
        let total = engine.union_rows.len();
        self.instance_rows = active_rows;
        if vsr_enabled() {
            eprintln!("[vsr] exact binary instance summands active={} total={total} all_original_instances={q}",self.instance_rows.len());
        }
        result
    }

    fn early_forms_eligible(&self) -> bool {
        matches!(&self.src,Src::Lazy(v) if self.early_forms.as_ref().is_some_and(|f|f.use_at_level(v.level())) && v.blocks()>1)
    }
    fn instance_round_early_forms(&self) -> [F256; 4] {
        let view = match &self.src {
            Src::Lazy(v) => v,
            _ => unreachable!(),
        };
        let q = view.blocks();
        let uk = q.trailing_zeros() as usize;
        let erho = self.eq_rho_table(uk, self.base.m());
        let eu = mpoly::eq_table256(&self.tau[..uk]);
        let eqw = view.eq_weights();
        let forms = self.early_forms.as_ref().unwrap();
        let pairs = q / 2;
        let threads = self.threads.min(pairs.max(1));
        let chunk = pairs.div_ceil(threads);
        let mut partials = vec![[F256::ZERO; 4]; threads];
        std::thread::scope(|scope| {
            for (worker, out) in partials.iter_mut().enumerate() {
                let erho = &erho;
                let eu = &eu;
                let eqw = &eqw;
                scope.spawn(move || {
                    for pair in worker * chunk..((worker + 1) * chunk).min(pairs) {
                        compiled_pair(out, forms, view, eqw, pair, erho, eu);
                    }
                });
            }
        });
        let mut out = [F256::ZERO; 4];
        for part in partials {
            for i in 0..4 {
                out[i] = out[i].add(part[i]);
            }
        }
        out
    }

    /// Degree-3 round polynomial `[c0..c3]`.
    pub fn round_polynomial(&mut self) -> Vec<F256> {
        let len = self.cur_len();
        let m = self.base.m();
        let t0 = std::time::Instant::now();
        if len == 1 {
            let (a, b, c) = self.terminals();
            let r = vec![self.scalar.mul(a.mul(b).add(c))];
            if vsr_enabled() {
                eprintln!(
                    "[vsr] terminal   {:>9} {:>9.3} s",
                    len,
                    t0.elapsed().as_secs_f64()
                );
            }
            return r;
        }
        let evals = if len > m {
            debug_assert!(self.row.is_none(), "row tables exist in instance phase");
            let r = match &self.src {
                Src::Flat { .. } => self.instance_round(len / m, m),
                Src::Lazy(_) if self.packed128_eligible() => self.instance_round_packed128(),
                Src::Lazy(_) if self.early_forms_eligible() => self.instance_round_early_forms(),
                Src::Lazy(_) => self.instance_round_lazy(len / m, m),
            };
            if vsr_enabled() {
                eprintln!(
                    "[vsr] instance   {:>9} {:>9.3} s",
                    len,
                    t0.elapsed().as_secs_f64()
                );
            }
            r
        } else {
            let r = self.row_round(len);
            if vsr_enabled() {
                eprintln!(
                    "[vsr] row        {:>9} {:>9.3} s",
                    len,
                    t0.elapsed().as_secs_f64()
                );
            }
            r
        };
        vandermonde_pub(&evals)
    }

    /// [attack-sumcheck W2] FUSED instance round for the two lockstep
    /// outer engines (Virtual Spartan drives Rel::Bin and Rel::Fld with
    /// the SAME instance challenges over the SAME witness): the per-pair z
    /// materialization (`accum` — the eq-weighted fold of the block's
    /// 2^level instances, the dominant instance-phase cost at level >= 1)
    /// is computed ONCE from THIS engine's view and consumed by both
    /// engines' matvec walks. Byte-identical to running each engine's
    /// `round_polynomial` separately: the two engines' views are equal by
    /// construction (same witness, same recorded binds — pinned by
    /// `sparse_outer_fused_matches_separate`), and every per-engine value
    /// here is the same pure function of (ra, rb, that engine's mats,
    /// that engine's tau-derived eu/erho) the separate round computes.
    /// Level-0 walks use the single-pass `lin_bit2`/`lin_row_k2` (one
    /// entry walk per matrix for BOTH instances). Falls back to separate
    /// rounds unless both engines are lazy, in the instance phase, at the
    /// same remaining cube length.
    pub fn round_polynomial_pair(&mut self, other: &mut SparseOuter<'_>) -> (Vec<F256>, Vec<F256>) {
        let len = self.cur_len();
        let m = self.base.m();
        let same_view = matches!((&self.src,&other.src),(Src::Lazy(a),Src::Lazy(b)) if a.same_source_and_point(b));
        if len == m
            && other.cur_len() == m
            && other.base.m() == m
            && self.row.is_none()
            && other.row.is_none()
            && same_view
        {
            let z = self.boundary_z();
            let (a, b, c) = matvec_f(&z, &self.base, &self.bool_mats);
            self.row = Some([a, b, c]);
            self.z_fold_cache = Some(z.clone());
            let (a, b, c) = matvec_f(&z, &other.base, &other.bool_mats);
            other.row = Some([a, b, c]);
            other.z_fold_cache = Some(z);
        }
        let fusable = len > m
            && self.row.is_none()
            && other.row.is_none()
            && other.cur_len() == len
            && other.base.m() == m
            && same_view;
        if !fusable {
            let a = self.round_polynomial();
            let b = other.round_polynomial();
            return (a, b);
        }
        // Level0 binary matvecs can use128 lanes instead of pair-at-a-time
        // bit reads. There are no folded rows to share in this first round.
        if self.packed128_eligible() || other.packed128_eligible() {
            return (self.round_polynomial(), other.round_polynomial());
        }
        let t0 = std::time::Instant::now();
        let view = match &self.src {
            Src::Lazy(v) => v,
            _ => unreachable!("checked above"),
        };
        let q_rem = len / m;
        let uk = view.log_q() - view.level();
        debug_assert_eq!(uk, q_rem.trailing_zeros() as usize);
        let erho_a = self.eq_rho_table(uk, m);
        let erho_b = other.eq_rho_table(uk, m);
        // eq over the remaining u coordinates is PER ENGINE (tau_bin and
        // tau_fld differ in the instance coords).
        let eu_scan = |tau: &[F256]| -> Vec<F256> {
            let mut eu = vec![F256::ZERO; q_rem];
            eu[0] = F256::ONE;
            let mut l = 1usize;
            for j in 0..uk {
                let tj = tau[j];
                for q in 0..l {
                    let h = eu[q].mul(tj);
                    eu[q + l] = h;
                    eu[q] = eu[q].add(h);
                }
                l *= 2;
            }
            eu
        };
        let eu_a = eu_scan(&self.tau);
        let eu_b = eu_scan(&other.tau);
        let pairs = q_rem / 2;
        let threads = self.threads.min(other.threads).min(pairs.max(1));
        let level = view.level();
        let eqw = view.eq_weights();
        let suffix_f: Vec<F256> = view.suffix().iter().map(|&k| F256::from_k(k)).collect();
        let suffix_k: &[K] = view.suffix();
        let w_vars = self.base.w_vars;
        debug_assert_eq!(other.base.w_vars, w_vars);
        // per-engine walk parameters
        let pa = EngWalk {
            mats: [
                &self.base.a.entries,
                &self.base.b.entries,
                &self.base.c.entries,
            ],
            row_start: &self.row_start,
            union: &self.instance_rows,
            bool_mats: &self.bool_mats,
            erho: &erho_a,
            eu: &eu_a,
        };
        let pb = EngWalk {
            mats: [
                &other.base.a.entries,
                &other.base.b.entries,
                &other.base.c.entries,
            ],
            row_start: &other.row_start,
            union: &other.instance_rows,
            bool_mats: &other.bool_mats,
            erho: &erho_b,
            eu: &eu_b,
        };
        let ca = self.early_forms.as_ref().filter(|f| f.use_at_level(level));
        let cb = other.early_forms.as_ref().filter(|f| f.use_at_level(level));
        let mut partials = vec![F256::ZERO; 4 * threads * 2];
        let clen = pairs.div_ceil(threads).max(1);
        {
            let blocks: Vec<&mut [F256]> = partials.chunks_mut(4 * 2).collect();
            let (pa, pb) = (&pa, &pb);
            let eqw = &eqw;
            let suffix_f = &suffix_f;
            std::thread::scope(|s| {
                let mut handles = Vec::new();
                for (c, chunk) in blocks.into_iter().enumerate() {
                    handles.push(s.spawn(move || {
                        let start = c * clen;
                        let end = ((c + 1) * clen).min(pairs);
                        if start >= end {
                            return;
                        }
                        let (mut ra, mut rb) = (vec![F256::ZERO; w_vars], vec![F256::ZERO; w_vars]);
                        for u2 in start..end {
                            let (ha, hb) = chunk.split_at_mut(4);
                            if level == 0 {
                                fused_pair_level0(ha, &pa, 2 * u2, 2 * u2 + 1, view, suffix_k);
                                fused_pair_level0(hb, &pb, 2 * u2, 2 * u2 + 1, view, suffix_k);
                            } else {
                                if ca.is_none() || cb.is_none() {
                                    accum_blocks(
                                        view,
                                        &eqw,
                                        level,
                                        2 * u2,
                                        2 * u2 + 1,
                                        &mut ra,
                                        &mut rb,
                                    );
                                }
                                if let Some(forms) = ca {
                                    compiled_pair(ha, forms, view, &eqw, u2, pa.erho, pa.eu);
                                } else {
                                    fused_pair_rows(ha, &pa, &ra, &rb, suffix_f, u2);
                                }
                                if let Some(forms) = cb {
                                    compiled_pair(hb, forms, view, &eqw, u2, pb.erho, pb.eu);
                                } else {
                                    fused_pair_rows(hb, &pb, &ra, &rb, suffix_f, u2);
                                }
                            }
                        }
                    }));
                }
                for h in handles {
                    let _ = h.join();
                }
            });
        }
        let mut ea = [F256::ZERO; 4];
        let mut eb = [F256::ZERO; 4];
        for c in 0..threads {
            for t in 0..4 {
                ea[t] = ea[t].add(partials[c * 8 + t]);
                eb[t] = eb[t].add(partials[c * 8 + 4 + t]);
            }
        }
        if vsr_enabled() {
            eprintln!(
                "[vsr] instance  {:>9} {:>9.3} s (fused)",
                len,
                t0.elapsed().as_secs_f64()
            );
        }
        (vandermonde_pub(&ea), vandermonde_pub(&eb))
    }

    /// Terminal (vA, vB, vC) after every round is bound.
    pub fn finish(&self) -> [F256; 3] {
        assert_eq!(self.cur_len(), 1);
        let (a, b, c) = self.terminals();
        [a, b, c]
    }

    /// The instance-folded z row at the current state: for Flat the
    /// materialized arrays (z after >= 1 bind; the K row when q = 1), for
    /// Lazy the eq-weighted fold of ALL instances over the bits (values
    /// identical — the suffix is a fold fixed point in char 2).
    fn boundary_z(&self) -> Vec<F256> {
        match &self.src {
            Src::Flat { z0, z } => {
                if z0.is_empty() {
                    z.clone()
                } else {
                    // q = 1, no instance binds ran: z0 is the single z row.
                    z0.iter().map(|&k| F256::from_k(k)).collect()
                }
            }
            Src::Lazy(v) => v.folded_z(),
        }
    }

    fn terminals(&self) -> (F256, F256, F256) {
        if let Some([a, b, c]) = &self.row {
            (a[0], b[0], c[0])
        } else {
            // Only reachable when no rounds ran (q = 1 path); compute the
            // row tables on demand.
            let zf = self.boundary_z();
            let (a, b, c) = matvec_f(&zf, &self.base, &self.bool_mats);
            (a[0], b[0], c[0])
        }
    }

    /// eq table over the RHO coordinates (tau[uk..]), pre-scaled by the
    /// running scalar: one XOR-fold multiply per entry.
    fn eq_rho_table(&self, uk: usize, m: usize) -> Vec<F256> {
        let rho_tau = &self.tau[uk..];
        let mut t = vec![F256::ZERO; m];
        t[0] = self.scalar;
        let mut l = 1usize;
        for &tj in rho_tau {
            for q in 0..l {
                let h = t[q].mul(tj);
                t[q + l] = h;
                t[q] = t[q].add(h);
            }
            l *= 2;
        }
        t
    }

    /// Instance-phase round message over the MATERIALIZED source (Flat):
    /// cube = (u: q_rem low bits, rho: high), entries pair along u bit 0;
    /// eq factors as eu(u) * erho(rho). Parallel over u-pairs with fixed
    /// chunk boundaries; partial [F256; 4] XOR-reductions in fixed chunk
    /// order (char-2 addition commutes), so the message is bit-identical
    /// for any thread count.
    ///
    /// Round-poly shape (Karatsuba on the u-pair product family): with
    /// p0 = Az0*Bz0, p1 = Az1*Bz1, cx = (Az0+Az1)(Bz0+Bz1) the t-bounds are
    /// ab_t = p0 + t*D + t^2*cx (D = cx+p0+p1) — 3 full multiplies per
    /// (pair, rho) instead of 4, all t-scalars via mul_small/mul_x. The eq
    /// factor splits e_t = e0u + t*(e0u+e1u) per PAIR, so the per-rho sums
    /// g_t = sum_rho erho*(ab_t + cz_t) accumulate UNscaled and scale once
    /// per pair: sum_rho e_t*erho*(...) = e_t*g_t exactly (char-2
    /// distributivity — bit-identical to the per-rho-scaled form).
    fn instance_round(&mut self, q_rem: usize, m: usize) -> [F256; 4] {
        let uk = q_rem.trailing_zeros() as usize; // remaining u coords
        let erho = self.eq_rho_table(uk, m);
        // eq over the remaining u coordinates (small scan).
        let mut eu = vec![F256::ZERO; q_rem];
        eu[0] = F256::ONE;
        let mut l = 1usize;
        for j in 0..uk {
            let tj = self.tau[j];
            for q in 0..l {
                let h = eu[q].mul(tj);
                eu[q + l] = h;
                eu[q] = eu[q].add(h);
            }
            l *= 2;
        }
        let pairs = q_rem / 2;
        let threads = self.threads.min(pairs.max(1));
        let mut partials = vec![F256::ZERO; 4 * threads];
        let clen = pairs.div_ceil(threads).max(1);
        let z0 = match &self.src {
            Src::Flat { z0, .. } => z0,
            _ => unreachable!("flat round on lazy source"),
        };
        let z = match &self.src {
            Src::Flat { z, .. } => z,
            _ => unreachable!("flat round on lazy source"),
        };
        let (ea, eb, ec) = (
            &self.base.a.entries,
            &self.base.b.entries,
            &self.base.c.entries,
        );
        let blocks: Vec<&mut [F256]> = partials.chunks_mut(4).collect();
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for (c, partials) in blocks.into_iter().enumerate() {
                let erho = &erho;
                let eu = &eu;
                let bm = &self.bool_mats;
                handles.push(s.spawn(move || {
                    let start = c * clen;
                    let end = ((c + 1) * clen).min(pairs);
                    if start >= end {
                        return;
                    }
                    let k_round1 = !z0.is_empty();
                    // per-thread matvec scratch, REUSED across pairs (the
                    // previous fresh m-length Vec per matvec memset
                    // ~512KB*6 per pair — gigabytes of pure zeroing).
                    if k_round1 {
                        let (mut k0, mut k1, mut k2, mut k3, mut k4, mut k5) = (
                            vec![K::ZERO; m],
                            vec![K::ZERO; m],
                            vec![K::ZERO; m],
                            vec![K::ZERO; m],
                            vec![K::ZERO; m],
                            vec![K::ZERO; m],
                        );
                        let (mut f0, mut f1, mut f2, mut f3, mut f4, mut f5) = (
                            vec![F256::ZERO; m],
                            vec![F256::ZERO; m],
                            vec![F256::ZERO; m],
                            vec![F256::ZERO; m],
                            vec![F256::ZERO; m],
                            vec![F256::ZERO; m],
                        );
                        let mv = |ents: &[(u32, u32, K)],
                                  is_bool: bool,
                                  base: usize,
                                  out: &mut Vec<K>| {
                            for slot in out.iter_mut() {
                                *slot = K::ZERO;
                            }
                            if is_bool {
                                for &(r, c2, val) in ents {
                                    if val.0 & 1 == 1 {
                                        let idx = base + c2 as usize;
                                        out[r as usize] = out[r as usize] + z0[idx];
                                    }
                                }
                            } else {
                                for &(r, c2, val) in ents {
                                    let idx = base + c2 as usize;
                                    out[r as usize] = out[r as usize] + val.mul(z0[idx]);
                                }
                            }
                        };
                        for u2 in start..end {
                            let (b0u, b1u) = (2 * u2 * m, (2 * u2 + 1) * m);
                            mv(ea, bm[0], b0u, &mut k0);
                            mv(eb, bm[1], b0u, &mut k1);
                            mv(ec, bm[2], b0u, &mut k2);
                            mv(ea, bm[0], b1u, &mut k3);
                            mv(eb, bm[1], b1u, &mut k4);
                            mv(ec, bm[2], b1u, &mut k5);
                            // embed to the F256 accumulator view (struct copies)
                            for rho in 0..m {
                                f0[rho] = F256::from_k(k0[rho]);
                                f1[rho] = F256::from_k(k1[rho]);
                                f2[rho] = F256::from_k(k2[rho]);
                                f3[rho] = F256::from_k(k3[rho]);
                                f4[rho] = F256::from_k(k4[rho]);
                                f5[rho] = F256::from_k(k5[rho]);
                            }
                            acc_pair_scaled(
                                partials,
                                erho,
                                eu[2 * u2],
                                eu[2 * u2 + 1],
                                &f0,
                                &f1,
                                &f2,
                                &f3,
                                &f4,
                                &f5,
                            );
                        }
                    } else {
                        let (mut f0, mut f1, mut f2, mut f3, mut f4, mut f5) = (
                            vec![F256::ZERO; m],
                            vec![F256::ZERO; m],
                            vec![F256::ZERO; m],
                            vec![F256::ZERO; m],
                            vec![F256::ZERO; m],
                            vec![F256::ZERO; m],
                        );
                        let mv = |ents: &[(u32, u32, K)],
                                  is_bool: bool,
                                  base: usize,
                                  out: &mut Vec<F256>| {
                            for slot in out.iter_mut() {
                                *slot = F256::ZERO;
                            }
                            if is_bool {
                                for &(r, c2, val) in ents {
                                    if val.0 & 1 == 1 {
                                        let idx = base + c2 as usize;
                                        out[r as usize] = out[r as usize].add(z[idx]);
                                    }
                                }
                            } else {
                                for &(r, c2, val) in ents {
                                    let idx = base + c2 as usize;
                                    out[r as usize] =
                                        out[r as usize].add(F256::from_k(val).mul(z[idx]));
                                }
                            }
                        };
                        for u2 in start..end {
                            let (b0u, b1u) = (2 * u2 * m, (2 * u2 + 1) * m);
                            mv(ea, bm[0], b0u, &mut f0);
                            mv(eb, bm[1], b0u, &mut f1);
                            mv(ec, bm[2], b0u, &mut f2);
                            mv(ea, bm[0], b1u, &mut f3);
                            mv(eb, bm[1], b1u, &mut f4);
                            mv(ec, bm[2], b1u, &mut f5);
                            acc_pair_scaled(
                                partials,
                                erho,
                                eu[2 * u2],
                                eu[2 * u2 + 1],
                                &f0,
                                &f1,
                                &f2,
                                &f3,
                                &f4,
                                &f5,
                            );
                        }
                    }
                }));
            }
            for h in handles {
                let _ = h.join();
            }
        });
        let mut acc = [F256::ZERO; 4];
        for c in 0..threads {
            for t in 0..4 {
                acc[t] = acc[t].add(partials[c * 4 + t]);
            }
        }
        acc
    }

    /// Instance-phase round message over the LAZY source: identical
    /// VALUES to `instance_round` (pinned by `sparse_outer_lazy_matches_flat`
    /// and the e2e byte-identity hashes), consumed without per-pair
    /// m-length scratch:
    ///
    /// - Round-poly shape: with p0 = Az0*Bz0, p1 = Az1*Bz1, cx =
    ///   (Az0+Az1)(Bz0+B1), D = cx+p0+p1 the t-bound is ab_t + c_t =
    ///   h0 + t·h1 + t²·h2 with h0 = p0+c0, h1 = D+(c0+c1), h2 = cx — so
    ///   each (pair, rho) needs THREE eq-weighted sums (G0,G1,G2) and
    ///   g_t = G0 + t·G1 + t²·G2 via mul_small (char-2 distributivity —
    ///   bit-identical to accumulating erho·(ab_t + c_t) per rho, 7 muls).
    /// - Level 0 (z = raw bits): for all-boolean matrices every matvec
    ///   value is a single BIT (XOR of selected witness bits) — the
    ///   Karatsuba family degenerates to bitwise ANDs and the eq-weighted
    ///   sums to masked XORs: ZERO field multiplies. Otherwise values
    ///   stay in the base field K (embedded products cost 1 K-mul,
    ///   eq-scaling 2: er·(h,0) = (er_lo·h, er_hi·h)).
    /// - Level >= 1: rows are the block's eq-weighted masked-XOR fold of
    ///   its 2^level instances (re-derived from the bits per round), the
    ///   products are Karatsuba F256 (3 muls) + 3 eq-scalings per rho.
    /// - Both levels consume matvec rows ON DEMAND from per-matrix CSR
    ///   ranges and iterate only the UNION of rows with entries (rows
    ///   outside contribute exact zeros); the old engine zeroed and
    ///   re-materialized six m-length vectors per pair (~4.5 MiB of pure
    ///   scratch traffic) before a 7-mul acc loop over all m rows.
    ///
    /// Fixed chunk boundaries and char-2 addition keep the message
    /// bit-identical for any thread count.
    fn instance_round_lazy(&mut self, q_rem: usize, m: usize) -> [F256; 4] {
        let view = match &self.src {
            Src::Lazy(v) => v,
            _ => unreachable!("lazy round on flat source"),
        };
        // remaining u coordinates (the flat path's uk = log2(q_rem)):
        // log_q minus the binds recorded so far. tau has already had the
        // bound coordinates removed, so tau[0..uk] are the remaining
        // instance coords and tau[uk..] the rho coords.
        let uk = view.log_q() - view.level();
        debug_assert_eq!(uk, q_rem.trailing_zeros() as usize);
        let erho = self.eq_rho_table(uk, m);
        // eq over the remaining u coordinates (small scan) — same as flat.
        let mut eu = vec![F256::ZERO; q_rem];
        eu[0] = F256::ONE;
        let mut l = 1usize;
        for j in 0..uk {
            let tj = self.tau[j];
            for q in 0..l {
                let h = eu[q].mul(tj);
                eu[q + l] = h;
                eu[q] = eu[q].add(h);
            }
            l *= 2;
        }
        let pairs = q_rem / 2;
        let threads = self.threads.min(pairs.max(1));
        let mut partials = vec![F256::ZERO; 4 * threads];
        // fold level (= binds recorded; 2^level instances per block).
        let level = view.level();
        // eq weights of the current fold level (2^level entries).
        let eqw = view.eq_weights();
        let suffix_f: Vec<F256> = view.suffix().iter().map(|&k| F256::from_k(k)).collect();
        let suffix_k: &[K] = view.suffix();
        let w_vars = self.base.w_vars;
        let mats = [
            &self.base.a.entries,
            &self.base.b.entries,
            &self.base.c.entries,
        ];
        let row_start = &self.row_start;
        let union = &self.instance_rows;
        let bm = &self.bool_mats;
        let all_bool = bm[0] && bm[1] && bm[2];
        let clen = pairs.div_ceil(threads).max(1);
        let blocks: Vec<&mut [F256]> = partials.chunks_mut(4).collect();
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for (c, partials) in blocks.into_iter().enumerate() {
                let erho = &erho;
                let eu = &eu;
                let eqw = &eqw;
                let suffix_f = &suffix_f;
                handles.push(s.spawn(move || {
                    let start = c * clen;
                    let end = ((c + 1) * clen).min(pairs);
                    if start >= end {
                        return;
                    }
                    if level == 0 {
                        if all_bool {
                            // All-boolean coefficients over bit z: every
                            // matvec value IS a bit. h0/h1/h2 as bits, the
                            // eq-weighted sums as branchless masked XORs.
                            // [attack-sumcheck W2] single-pass u0/u1: one
                            // entry walk per matrix computes BOTH instances'
                            // bits (was 6 walks per (pair, row)).
                            for u2 in start..end {
                                let (u0, u1) = (2 * u2, 2 * u2 + 1);
                                let (mut g0, mut g1, mut g2) = (F256::ZERO, F256::ZERO, F256::ZERO);
                                for &rho in union.iter() {
                                    let r = rho as usize;
                                    let (a0, a1) = lin_bit2(
                                        mats[0],
                                        row_start[0][r] as usize,
                                        row_start[0][r + 1] as usize,
                                        u0,
                                        u1,
                                        view,
                                        suffix_k,
                                    );
                                    let (b0, b1) = lin_bit2(
                                        mats[1],
                                        row_start[1][r] as usize,
                                        row_start[1][r + 1] as usize,
                                        u0,
                                        u1,
                                        view,
                                        suffix_k,
                                    );
                                    let (c0, c1) = lin_bit2(
                                        mats[2],
                                        row_start[2][r] as usize,
                                        row_start[2][r + 1] as usize,
                                        u0,
                                        u1,
                                        view,
                                        suffix_k,
                                    );
                                    let cx = (a0 ^ a1) & (b0 ^ b1);
                                    let h0 = (a0 & b0) ^ c0;
                                    let h1 = cx ^ (a0 & b0) ^ (a1 & b1) ^ c0 ^ c1;
                                    let h2 = cx;
                                    let er = erho[r];
                                    let m0 = 0u128.wrapping_sub(h0 as u128);
                                    let m1 = 0u128.wrapping_sub(h1 as u128);
                                    let m2 = 0u128.wrapping_sub(h2 as u128);
                                    g0 = F256 {
                                        lo: K(g0.lo.0 ^ (er.lo.0 & m0)),
                                        hi: K(g0.hi.0 ^ (er.hi.0 & m0)),
                                    };
                                    g1 = F256 {
                                        lo: K(g1.lo.0 ^ (er.lo.0 & m1)),
                                        hi: K(g1.hi.0 ^ (er.hi.0 & m1)),
                                    };
                                    g2 = F256 {
                                        lo: K(g2.lo.0 ^ (er.lo.0 & m2)),
                                        hi: K(g2.hi.0 ^ (er.hi.0 & m2)),
                                    };
                                }
                                pair_scaled_from_g(
                                    partials,
                                    eu[2 * u2],
                                    eu[2 * u2 + 1],
                                    g0,
                                    g1,
                                    g2,
                                );
                            }
                        } else {
                            // General coefficients: level-0 values stay in
                            // K — Karatsuba is 3 K-muls per rho, and each
                            // eq-scaling er·(h,0) is 2 K-muls (values
                            // identical to the embedded-F256 products).
                            // [attack-sumcheck W2] single-pass u0/u1.
                            for u2 in start..end {
                                let (u0, u1) = (2 * u2, 2 * u2 + 1);
                                let (mut g0, mut g1, mut g2) = (F256::ZERO, F256::ZERO, F256::ZERO);
                                for &rho in union.iter() {
                                    let r = rho as usize;
                                    let (a0, a1) = lin_row_k2(
                                        mats[0],
                                        row_start[0][r] as usize,
                                        row_start[0][r + 1] as usize,
                                        u0,
                                        u1,
                                        view,
                                        suffix_k,
                                    );
                                    let (b0, b1) = lin_row_k2(
                                        mats[1],
                                        row_start[1][r] as usize,
                                        row_start[1][r + 1] as usize,
                                        u0,
                                        u1,
                                        view,
                                        suffix_k,
                                    );
                                    let (c0, c1) = lin_row_k2(
                                        mats[2],
                                        row_start[2][r] as usize,
                                        row_start[2][r + 1] as usize,
                                        u0,
                                        u1,
                                        view,
                                        suffix_k,
                                    );
                                    let p0 = a0.mul(b0);
                                    let p1 = a1.mul(b1);
                                    let cx = a0.add(a1).mul(b0.add(b1));
                                    let h0 = p0.add(c0);
                                    let h1 = cx.add(p0).add(p1).add(c0).add(c1);
                                    let h2 = cx;
                                    let er = erho[r];
                                    g0 = F256 {
                                        lo: g0.lo.add(er.lo.mul(h0)),
                                        hi: g0.hi.add(er.hi.mul(h0)),
                                    };
                                    g1 = F256 {
                                        lo: g1.lo.add(er.lo.mul(h1)),
                                        hi: g1.hi.add(er.hi.mul(h1)),
                                    };
                                    g2 = F256 {
                                        lo: g2.lo.add(er.lo.mul(h2)),
                                        hi: g2.hi.add(er.hi.mul(h2)),
                                    };
                                }
                                pair_scaled_from_g(
                                    partials,
                                    eu[2 * u2],
                                    eu[2 * u2 + 1],
                                    g0,
                                    g1,
                                    g2,
                                );
                            }
                        }
                    } else {
                        // Level >= 1: fold each block's 2^level instances
                        // into per-thread row buffers (eq-weighted masked
                        // XOR from the bits — reused across pairs), then
                        // consume matvec rows on demand over the union.
                        let (mut ra, mut rb) = (vec![F256::ZERO; w_vars], vec![F256::ZERO; w_vars]);
                        let mut accum = |block: usize, row: &mut [F256]| {
                            let bs = 1usize << level;
                            let u0 = block * bs;
                            for slot in row.iter_mut() {
                                *slot = F256::ZERO;
                            }
                            for i in 0..bs {
                                let wgt = &eqw[i];
                                if wgt.is_zero() {
                                    continue;
                                }
                                view.xor_row_into(u0 + i, wgt, row);
                            }
                        };
                        let (mut tacc, mut tlin) = (0u128, 0u128);
                        for u2 in start..end {
                            let ta = std::time::Instant::now();
                            accum(2 * u2, &mut ra);
                            accum(2 * u2 + 1, &mut rb);
                            let tb = std::time::Instant::now();
                            tacc += (tb - ta).as_nanos();
                            let (mut g0, mut g1, mut g2) = (F256::ZERO, F256::ZERO, F256::ZERO);
                            for &rho in union.iter() {
                                let r = rho as usize;
                                let a0 = lin_row_f(
                                    mats[0],
                                    row_start[0][r] as usize,
                                    row_start[0][r + 1] as usize,
                                    &ra,
                                    suffix_f,
                                    bm[0],
                                );
                                let b0 = lin_row_f(
                                    mats[1],
                                    row_start[1][r] as usize,
                                    row_start[1][r + 1] as usize,
                                    &ra,
                                    suffix_f,
                                    bm[1],
                                );
                                let c0 = lin_row_f(
                                    mats[2],
                                    row_start[2][r] as usize,
                                    row_start[2][r + 1] as usize,
                                    &ra,
                                    suffix_f,
                                    bm[2],
                                );
                                let a1 = lin_row_f(
                                    mats[0],
                                    row_start[0][r] as usize,
                                    row_start[0][r + 1] as usize,
                                    &rb,
                                    suffix_f,
                                    bm[0],
                                );
                                let b1 = lin_row_f(
                                    mats[1],
                                    row_start[1][r] as usize,
                                    row_start[1][r + 1] as usize,
                                    &rb,
                                    suffix_f,
                                    bm[1],
                                );
                                let c1 = lin_row_f(
                                    mats[2],
                                    row_start[2][r] as usize,
                                    row_start[2][r + 1] as usize,
                                    &rb,
                                    suffix_f,
                                    bm[2],
                                );
                                let p0 = a0.mul(b0);
                                let p1 = a1.mul(b1);
                                let cx = a0.add(a1).mul(b0.add(b1));
                                let h0 = p0.add(c0);
                                let h1 = cx.add(p0).add(p1).add(c0).add(c1);
                                let h2 = cx;
                                let er = erho[r];
                                g0 = g0.add(er.mul(h0));
                                g1 = g1.add(er.mul(h1));
                                g2 = g2.add(er.mul(h2));
                            }
                            pair_scaled_from_g(partials, eu[2 * u2], eu[2 * u2 + 1], g0, g1, g2);
                            tlin += (std::time::Instant::now() - tb).as_nanos();
                        }
                        if std::env::var("MAGNETAR_VSR").as_deref() == Ok("2") {
                            eprintln!(
                                "[vsr] lvl{} accum={:.3}s lin={:.3}s",
                                level,
                                tacc as f64 / 1e9,
                                tlin as f64 / 1e9
                            );
                        }
                    }
                }));
            }
            for h in handles {
                let _ = h.join();
            }
        });
        let mut acc = [F256::ZERO; 4];
        for c in 0..threads {
            for t in 0..4 {
                acc[t] = acc[t].add(partials[c * 4 + t]);
            }
        }
        acc
    }

    /// Row-phase round message: cube = rho only, entries pair along rho
    /// bit 0; row tables bound in place between rounds. Same Karatsuba
    /// product family as the instance phase (3 full muls per pair; the eq
    /// values are per-entry, so e_t scales per pair).
    fn row_round(&mut self, len: usize) -> [F256; 4] {
        if self.row.is_none() {
            // Phase boundary: az = A * z_fold over the single folded z
            // (materialized from the source — for Lazy, the eq-fold of
            // ALL instances over the bits, cached for the inner
            // sum-check), then the source is dropped.
            let m = self.base.m();
            debug_assert_eq!(self.cur_len(), m);
            let zf = self.boundary_z();
            let (a, b, c) = matvec_f(&zf, &self.base, &self.bool_mats);
            self.row = Some([a, b, c]);
            self.z_fold_cache = Some(zf);
            self.src = Src::Flat {
                z0: Vec::new(),
                z: Vec::new(),
            };
        }
        let [az, bz, cz] = self.row.as_ref().unwrap();
        let mut eqv = vec![F256::ZERO; len];
        eqv[0] = self.scalar;
        let mut l = 1usize;
        for &tj in &self.tau {
            for q in 0..l {
                let h = eqv[q].mul(tj);
                eqv[q + l] = h;
                eqv[q] = eqv[q].add(h);
            }
            l *= 2;
        }
        let pairs = len / 2;
        let threads = self.threads.min(pairs.max(1));
        let mut partials = vec![F256::ZERO; 4 * threads];
        let clen = pairs.div_ceil(threads).max(1);
        let blocks: Vec<&mut [F256]> = partials.chunks_mut(4).collect();
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for (c, partials) in blocks.into_iter().enumerate() {
                let eqv = &eqv;
                handles.push(s.spawn(move || {
                    let start = c * clen;
                    let end = ((c + 1) * clen).min(pairs);
                    for i in start..end {
                        let e0 = eqv[2 * i];
                        let e1 = eqv[2 * i + 1];
                        let a0 = az[2 * i];
                        let a1 = az[2 * i + 1];
                        let b0 = bz[2 * i];
                        let b1 = bz[2 * i + 1];
                        let cc0 = cz[2 * i];
                        let cc1 = cz[2 * i + 1];
                        let de = e0.add(e1);
                        let e2 = e0.add(de.mul_small(2));
                        let e3 = e0.add(de.mul_small(3));
                        // Karatsuba product family (see instance_round);
                        // t^2 as FIELD squares: 4 and 5 (char 2).
                        let p0 = a0.mul(b0);
                        let p1 = a1.mul(b1);
                        let cx = a0.add(a1).mul(b0.add(b1));
                        let d = cx.add(p0).add(p1);
                        let ab2 = p0.add(d.mul_small(2)).add(cx.mul_small(4));
                        let ab3 = p0.add(d.mul_small(3)).add(cx.mul_small(5));
                        let dcc = cc0.add(cc1);
                        let c2 = cc0.add(dcc.mul_small(2));
                        let c3 = cc0.add(dcc.mul_small(3));
                        partials[0] = partials[0].add(e0.mul(p0.add(cc0)));
                        partials[1] = partials[1].add(e1.mul(p1.add(cc1)));
                        partials[2] = partials[2].add(e2.mul(ab2.add(c2)));
                        partials[3] = partials[3].add(e3.mul(ab3.add(c3)));
                    }
                }));
            }
            for h in handles {
                let _ = h.join();
            }
        });
        let mut acc = [F256::ZERO; 4];
        for c in 0..threads {
            for t in 0..4 {
                acc[t] = acc[t].add(partials[c * 4 + t]);
            }
        }
        acc
    }

    /// Bind cube variable 0 at `c` (drawn from the round message).
    pub fn bind(&mut self, c: F256) {
        let len = self.cur_len();
        if len == 1 {
            return;
        }
        self.scalar = self.scalar.mul(
            F256::ONE
                .add(c)
                .mul(F256::ONE.add(self.tau[0]))
                .add(c.mul(self.tau[0])),
        );
        self.tau.remove(0);
        let m = self.base.m();
        if len > m {
            match &mut self.src {
                // Instance phase, flat source: fold z along u (pairs of
                // instance slices). Parallel over u-pair blocks with FIXED
                // m-aligned boundaries: every output slot is written by
                // exactly one worker as a pure function of the inputs
                // (bit-identical for any thread count).
                Src::Flat { z0, z } => {
                    let q_rem = len / m;
                    let half = len / 2;
                    let mut nz: Vec<F256> = vec![F256::ZERO; half];
                    let pair = |x0: F256, x1: F256| x0.add(c.mul(x0.add(x1)));
                    let upairs = q_rem / 2;
                    let threads = self.threads.min(upairs.max(1));
                    let clen = upairs.div_ceil(threads).max(1) * m;
                    {
                        let (z0r, zr): (&Vec<K>, &Vec<F256>) = (z0, z);
                        let blocks: Vec<&mut [F256]> = nz.chunks_mut(clen).collect();
                        std::thread::scope(|s| {
                            let mut handles = Vec::new();
                            for (bi, blk) in blocks.into_iter().enumerate() {
                                handles.push(s.spawn(move || {
                                    let u0 = (bi * clen) / m;
                                    for (k, out) in blk.iter_mut().enumerate() {
                                        let u2 = u0 + k / m;
                                        let y = k % m;
                                        let i0 = (2 * u2) * m + y;
                                        let i1 = (2 * u2 + 1) * m + y;
                                        let x0 = if z0r.is_empty() {
                                            zr[i0]
                                        } else {
                                            F256::from_k(z0r[i0])
                                        };
                                        let x1 = if z0r.is_empty() {
                                            zr[i1]
                                        } else {
                                            F256::from_k(z0r[i1])
                                        };
                                        *out = pair(x0, x1);
                                    }
                                }));
                            }
                            for h in handles {
                                let _ = h.join();
                            }
                        });
                    }
                    *z = nz;
                    z0.clear();
                    z0.shrink_to_fit();
                }
                // Instance phase, lazy source: the fold is recorded, not
                // materialized (rounds re-derive chunk rows from the bits
                // with the recorded eq weights — same values).
                Src::Lazy(v) => v.bind(c),
            }
        } else if self.row.is_some() {
            let [a, b, cc] = self.row.as_mut().unwrap();
            for v in [a, b, cc] {
                let half = v.len() / 2;
                let threads = self.threads.min(half.max(1));
                let clen = half.div_ceil(threads).max(1);
                let mut scratch = vec![F256::ZERO; half];
                {
                    let src: &[F256] = &v[..];
                    let blocks: Vec<&mut [F256]> = scratch.chunks_mut(clen).collect();
                    std::thread::scope(|s| {
                        let mut handles = Vec::new();
                        for (bi, blk) in blocks.into_iter().enumerate() {
                            handles.push(s.spawn(move || {
                                let base = bi * clen;
                                for (k, out) in blk.iter_mut().enumerate() {
                                    let i = base + k;
                                    *out = src[2 * i].add(c.mul(src[2 * i].add(src[2 * i + 1])));
                                }
                            }));
                        }
                        for h in handles {
                            let _ = h.join();
                        }
                    });
                }
                v[..half].copy_from_slice(&scratch);
                v.truncate(half);
            }
        } else {
            unreachable!(
                "row-phase bind before the row tables were built \
                 (round_polynomial must run first)"
            );
        }
    }
}

/// The three row tables A·z, B·z, C·z over a folded z row (F256 values):
/// bool matrices accumulate by add (0/1 coefficients mask exactly);
/// otherwise from_k(v)·z — the embedding is a field homomorphism, so the
/// values match K-domain products embedded after the fact.
fn matvec_f(zf: &[F256], base: &R1cs, bool_mats: &[bool; 3]) -> (Vec<F256>, Vec<F256>, Vec<F256>) {
    let m = base.m();
    debug_assert_eq!(zf.len(), m);
    let run = |ents: &[(u32, u32, K)], is_bool: bool| -> Vec<F256> {
        let mut out = vec![F256::ZERO; m];
        if is_bool {
            for &(r, c, v) in ents {
                if v.0 & 1 == 1 {
                    out[r as usize] = out[r as usize].add(zf[c as usize]);
                }
            }
        } else {
            for &(r, c, v) in ents {
                out[r as usize] = out[r as usize].add(F256::from_k(v).mul(zf[c as usize]));
            }
        }
        out
    };
    (
        run(&base.a.entries, bool_mats[0]),
        run(&base.b.entries, bool_mats[1]),
        run(&base.c.entries, bool_mats[2]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r1cs::{Mat, SparseMat};
    use crate::WitnessBits;
    use msumcheck::R1csEqCheck;

    fn splitmix(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9E3779B97F4A7C15);
        let z = *s;
        let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB)
    }

    fn rand_k(s: &mut u64) -> K {
        K(((splitmix(s) as u128) << 64) | splitmix(s) as u128)
    }

    fn rand_f256(s: &mut u64) -> F256 {
        F256 {
            lo: rand_k(s),
            hi: rand_k(s),
        }
    }

    /// The sparse-outer engine must produce BIT-IDENTICAL round
    /// polynomials, terminals, and eq scalar to the dense R1csEqCheck on
    /// identical challenge sequences, at synthetic and real shapes.
    #[test]
    fn sparse_outer_matches_dense() {
        let mut s = 0x5EED_2026u64;
        for (log_q, log_m) in [(2usize, 4usize), (3, 4), (2, 6), (3, 8), (7, 14)] {
            let q = 1usize << log_q;
            let m = 1usize << log_m;
            // Random sparse-ish matrices with ~1.5 nnz per row.
            let mut mk = || -> SparseMat {
                let mut ents = Vec::new();
                for row in 0..m as u32 {
                    for _ in 0..2 {
                        let col = (splitmix(&mut s) % m as u64) as u32;
                        let v = rand_k(&mut s);
                        if v != K::ZERO {
                            ents.push((row, col, v));
                        }
                    }
                }
                ents.sort_by_key(|&(r, c, _)| (r, c));
                ents.dedup_by_key(|&mut (r, c, _)| (r, c));
                SparseMat::from_entries(m, m, ents)
            };
            let a = mk();
            let b = mk();
            let c = mk();
            let base = R1cs::new(a.clone(), b.clone(), c.clone(), m / 2, m / 2 - 1).unwrap();
            let z_flat: Vec<K> = (0..q * m).map(|_| rand_k(&mut s)).collect();
            let n = log_q + log_m;
            let tau: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
            let chals: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();

            // Dense reference: block tables as simd.rs builds them.
            let block = |mat: &SparseMat| -> Vec<K> {
                let mut t = vec![K::ZERO; q * m];
                for u in 0..q {
                    let mut az = vec![K::ZERO; m];
                    for &(r, c, v) in &mat.entries {
                        az[r as usize] = az[r as usize] + v.mul(z_flat[u * m + c as usize]);
                    }
                    for rho in 0..m {
                        t[rho * q + u] = az[rho];
                    }
                }
                t
            };
            let az = block(&a);
            let bz = block(&b);
            let cz = block(&c);

            let mut dense = R1csEqCheck::new_k(az, bz, cz, tau.clone());
            let mut sparse = SparseOuter::new(z_flat.clone(), &base, log_q, tau.clone());
            assert_eq!(dense.num_rounds(), sparse.num_rounds());
            for (r, &ch) in chals.iter().enumerate() {
                let pd = dense.round_polynomial();
                let ps = sparse.round_polynomial();
                assert_eq!(pd, ps, "round {r} (log_q {log_q}, log_m {log_m})");
                dense.bind(ch);
                sparse.bind(ch);
            }
            let eq_d = dense.eq_scalar();
            let fd = dense.finish();
            let fs = sparse.finish();
            assert_eq!(fd, fs, "terminals (log_q {log_q}, log_m {log_m})");
            assert_eq!(eq_d, sparse.eq_scalar(), "eq scalar");
        }
    }

    /// The LAZY source (bit-packed W + uniform suffix, chunked folds)
    /// must produce BIT-IDENTICAL round polynomials, terminals, eq scalar,
    /// AND folded z to the FLAT engine on the same witnesses (the
    /// production path's byte-identity pin at engine level).
    #[test]
    fn sparse_outer_lazy_matches_flat() {
        let mut s = 0x2BAD_2026u64;
        for (log_q, log_m) in [(1usize, 4usize), (2, 5), (3, 6), (0, 6), (5, 8), (6, 11)] {
            let q = 1usize << log_q;
            let m = 1usize << log_m;
            let w_vars = m / 2;
            // Random sparse-ish matrices with ~1.5 nnz per row, some rows
            // with 0/1 coefficients (bool-mat path).
            let mut mk = || -> SparseMat {
                let mut ents = Vec::new();
                for row in 0..m as u32 {
                    for _ in 0..2 {
                        let col = (splitmix(&mut s) % m as u64) as u32;
                        let v = if splitmix(&mut s) & 1 == 1 {
                            K(splitmix(&mut s) as u128 & 1)
                        } else {
                            rand_k(&mut s)
                        };
                        if v != K::ZERO {
                            ents.push((row, col, v));
                        }
                    }
                }
                ents.sort_by_key(|&(r, c, _)| (r, c));
                ents.dedup_by_key(|&mut (r, c, _)| (r, c));
                SparseMat::from_entries(m, m, ents)
            };
            let a = mk();
            let b = mk();
            let c = mk();
            let base = R1cs::new(a, b, c, w_vars, w_vars - 1).unwrap();
            // BIT witnesses (protocol contract: W is bit-valued) + uniform
            // (1, x) suffix bits.
            let w_rows: Vec<Vec<K>> = (0..q)
                .map(|_| {
                    (0..w_vars)
                        .map(|_| K(splitmix(&mut s) as u128 & 1))
                        .collect()
                })
                .collect();
            let suffix: Vec<K> = (0..w_vars)
                .map(|_| K(splitmix(&mut s) as u128 & 1))
                .collect();
            let w_bits = WitnessBits::from_k_rows(&w_rows, w_vars);
            let suffix_ref = &suffix;
            let w_ref = &w_rows;
            let z_flat: Vec<K> = (0..q)
                .flat_map(|u| {
                    (0..m).map(move |y| {
                        if y % 2 == 0 {
                            w_ref[u][y / 2]
                        } else {
                            suffix_ref[y / 2]
                        }
                    })
                })
                .collect();
            let n = log_q + log_m;
            let tau: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
            let chals: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();

            let mut flat = SparseOuter::new(z_flat, &base, log_q, tau.clone());
            let mut lazy = SparseOuter::new_lazy(&w_bits, suffix, &base, log_q, tau.clone());
            assert_eq!(flat.num_rounds(), lazy.num_rounds());
            for (r, &ch) in chals.iter().enumerate() {
                let pf = flat.round_polynomial();
                let pl = lazy.round_polynomial();
                assert_eq!(pf, pl, "round {r} (log_q {log_q}, log_m {log_m})");
                flat.bind(ch);
                lazy.bind(ch);
            }
            assert_eq!(flat.eq_scalar(), lazy.eq_scalar(), "eq scalar");
            assert_eq!(flat.finish(), lazy.finish(), "terminals");
            // folded z: flat's boundary z vs lazy's cache (bit-identical).
            assert_eq!(flat.take_folded_z(), lazy.take_folded_z(), "folded z");
        }
    }

    /// [attack-sumcheck W2] The FUSED lockstep round (one shared accum +
    /// single-pass u0/u1 level-0 walks, both engines' polynomials from one
    /// pass) must produce BIT-IDENTICAL round polynomials, terminals and
    /// eq scalars to running the two lazy engines separately — the
    /// production path's byte-identity pin for the fused driver. One
    /// engine all-bool (the Bin relation's shape), one general (Fld).
    #[test]
    fn sparse_outer_fused_matches_separate() {
        let mut s = 0xF05E_2026u64;
        for (log_q, log_m) in [(1usize, 4usize), (2, 5), (3, 6), (5, 8), (6, 10)] {
            let q = 1usize << log_q;
            let m = 1usize << log_m;
            let w_vars = m / 2;
            let mk = |s: &mut u64, force_bool: bool| -> SparseMat {
                let mut ents = Vec::new();
                for row in 0..m as u32 {
                    for _ in 0..2 {
                        let col = (splitmix(s) % m as u64) as u32;
                        let v = if force_bool || splitmix(s) & 1 == 1 {
                            K(splitmix(s) as u128 & 1)
                        } else {
                            rand_k(s)
                        };
                        if v != K::ZERO {
                            ents.push((row, col, v));
                        }
                    }
                }
                ents.sort_by_key(|&(r, c, _)| (r, c));
                ents.dedup_by_key(|&mut (r, c, _)| (r, c));
                SparseMat::from_entries(m, m, ents)
            };
            let base_bool = R1cs::new(
                mk(&mut s, true),
                mk(&mut s, true),
                mk(&mut s, true),
                w_vars,
                w_vars - 1,
            )
            .unwrap();
            let base_gen = R1cs::new(
                mk(&mut s, false),
                mk(&mut s, false),
                mk(&mut s, false),
                w_vars,
                w_vars - 1,
            )
            .unwrap();
            let w_rows: Vec<Vec<K>> = (0..q)
                .map(|_| {
                    (0..w_vars)
                        .map(|_| K(splitmix(&mut s) as u128 & 1))
                        .collect()
                })
                .collect();
            let suffix: Vec<K> = (0..w_vars)
                .map(|_| K(splitmix(&mut s) as u128 & 1))
                .collect();
            let w_bits = WitnessBits::from_k_rows(&w_rows, w_vars);
            let n = log_q + log_m;
            let tau_bin: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
            let tau_fld: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
            let chals: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();

            // Separate run.
            let mut sa =
                SparseOuter::new_lazy(&w_bits, suffix.clone(), &base_bool, log_q, tau_bin.clone());
            let mut sb =
                SparseOuter::new_lazy(&w_bits, suffix.clone(), &base_gen, log_q, tau_fld.clone());
            // Fused run.
            let mut fa =
                SparseOuter::new_lazy(&w_bits, suffix.clone(), &base_bool, log_q, tau_bin.clone());
            let mut fb = SparseOuter::new_lazy(&w_bits, suffix, &base_gen, log_q, tau_fld.clone());
            for (r, &ch) in chals.iter().enumerate() {
                let pa = sa.round_polynomial();
                let pb = sb.round_polynomial();
                let (qa, qb) = fa.round_polynomial_pair(&mut fb);
                assert_eq!(pa, qa, "engine A round {r} (log_q {log_q}, log_m {log_m})");
                assert_eq!(pb, qb, "engine B round {r} (log_q {log_q}, log_m {log_m})");
                sa.bind(ch);
                sb.bind(ch);
                fa.bind(ch);
                fb.bind(ch);
            }
            assert_eq!(sa.eq_scalar(), fa.eq_scalar(), "eq scalar A");
            assert_eq!(sb.eq_scalar(), fb.eq_scalar(), "eq scalar B");
            assert_eq!(sa.finish(), fa.finish(), "terminals A");
            assert_eq!(sb.finish(), fb.finish(), "terminals B");
            assert_eq!(sa.take_folded_z(), fa.take_folded_z(), "folded z A");
        }
    }

    /// ALL-BOOLEAN matrices over bit witnesses (the real bin relation's
    /// shape): level-0 matvec values are single bits and the engine takes
    /// the masked-XOR fast path — must still be BIT-IDENTICAL to the FLAT
    /// engine (and to this reference loop) on every round.
    #[test]
    fn sparse_outer_lazy_bool_matches_flat() {
        let mut s = 0xB007_2026u64;
        for (log_q, log_m) in [(1usize, 4usize), (2, 6), (3, 7), (0, 5), (4, 9)] {
            let q = 1usize << log_q;
            let m = 1usize << log_m;
            let w_vars = m / 2;
            let mut mk = || -> SparseMat {
                let mut ents = Vec::new();
                for row in 0..m as u32 {
                    for _ in 0..2 {
                        let col = (splitmix(&mut s) % m as u64) as u32;
                        let v = K(splitmix(&mut s) as u128 & 1);
                        if v != K::ZERO {
                            ents.push((row, col, v));
                        }
                    }
                }
                ents.sort_by_key(|&(r, c, _)| (r, c));
                ents.dedup_by_key(|&mut (r, c, _)| (r, c));
                SparseMat::from_entries(m, m, ents)
            };
            let a = mk();
            let b = mk();
            let c = mk();
            let base = R1cs::new(a, b, c, w_vars, w_vars - 1).unwrap();
            let w_rows: Vec<Vec<K>> = (0..q)
                .map(|_| {
                    (0..w_vars)
                        .map(|_| K(splitmix(&mut s) as u128 & 1))
                        .collect()
                })
                .collect();
            let suffix: Vec<K> = (0..w_vars)
                .map(|_| K(splitmix(&mut s) as u128 & 1))
                .collect();
            let w_bits = WitnessBits::from_k_rows(&w_rows, w_vars);
            let suffix_ref = &suffix;
            let w_ref = &w_rows;
            let z_flat: Vec<K> = (0..q)
                .flat_map(|u| {
                    (0..m).map(move |y| {
                        if y % 2 == 0 {
                            w_ref[u][y / 2]
                        } else {
                            suffix_ref[y / 2]
                        }
                    })
                })
                .collect();
            let n = log_q + log_m;
            let tau: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
            let chals: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();

            let mut flat = SparseOuter::new(z_flat, &base, log_q, tau.clone());
            let mut lazy = SparseOuter::new_lazy(&w_bits, suffix, &base, log_q, tau.clone());
            for (r, &ch) in chals.iter().enumerate() {
                let pf = flat.round_polynomial();
                let pl = lazy.round_polynomial();
                assert_eq!(pf, pl, "round {r} (log_q {log_q}, log_m {log_m})");
                flat.bind(ch);
                lazy.bind(ch);
            }
            assert_eq!(flat.eq_scalar(), lazy.eq_scalar(), "eq scalar");
            assert_eq!(flat.finish(), lazy.finish(), "terminals");
            assert_eq!(flat.take_folded_z(), lazy.take_folded_z(), "folded z");
        }
    }
    #[test]
    fn packed128_first_round_matches_scalar_and_dense_across_blocks() {
        let mut seed = 0x128b17u64;
        for (log_q, log_m) in [(1usize, 4usize), (7, 6), (8, 6), (9, 7)] {
            let (q, m) = (1usize << log_q, 1usize << log_m);
            let width = m / 2;
            let make = |offset: u32| {
                let mut entries = Vec::new();
                for row in 0..m as u32 {
                    for k in 0..4u32 {
                        if (row + k + offset) % 3 != 0 {
                            entries.push((row, (row * 7 + k + offset) % m as u32, K::ONE));
                        }
                    }
                }
                entries.sort_by_key(|&(r, c, _)| (r, c));
                SparseMat::from_entries(m, m, entries)
            };
            let base = R1cs::new(make(0), make(7), make(13), width, width - 1).unwrap();
            let rows: Vec<Vec<K>> = (0..q)
                .map(|_| {
                    (0..width)
                        .map(|_| K(splitmix(&mut seed) as u128 & 1))
                        .collect()
                })
                .collect();
            let suffix: Vec<K> = (0..width)
                .map(|_| K(splitmix(&mut seed) as u128 & 1))
                .collect();
            let w = WitnessBits::from_k_rows(&rows, width);
            let tau: Vec<_> = (0..log_q + log_m).map(|_| rand_f256(&mut seed)).collect();
            let mut packed = SparseOuter::new_lazy(&w, suffix.clone(), &base, log_q, tau.clone())
                .with_threads(3);
            assert!(packed.packed128_eligible());
            let scalar = packed.instance_round_lazy(q, m);
            let wide = packed.instance_round_packed128();
            assert_eq!(wide, scalar, "q={q}");
            let mut single = SparseOuter::new_lazy(&w, suffix.clone(), &base, log_q, tau.clone())
                .with_threads(1);
            assert_eq!(single.instance_round_packed128(), wide);
            let flat: Vec<_> = (0..q)
                .flat_map(|u| {
                    (0..m).map({
                        let rows = &rows;
                        let suffix = &suffix;
                        move |y| {
                            if y % 2 == 0 {
                                rows[u][y / 2]
                            } else {
                                suffix[y / 2]
                            }
                        }
                    })
                })
                .collect();
            let mut reference = SparseOuter::new(flat, &base, log_q, tau.clone()).with_threads(2);
            assert_eq!(vandermonde_pub(&wide), reference.round_polynomial());
            // General coefficients must stay on the exact field path.
            let mut general = base.clone();
            general.a.entries[0].2 = K(2);
            let fallback = SparseOuter::new_lazy(&w, suffix, &general, log_q, tau);
            assert!(!fallback.packed128_eligible());
        }
    }
    #[test]
    fn compiled_early_images_match_dense_for_structured_k_rows_every_round() {
        let mut seed = 0xc0ffee781u64;
        let (log_q, log_m) = (8usize, 9usize);
        let (q, m) = (1usize << log_q, 1usize << log_m);
        let width = m / 2;
        let matrix = |start: usize, bits: usize, shift: usize| {
            let mut entries = Vec::new();
            for row in 0..9u32 {
                for bit in 0..bits {
                    entries.push((row, (2 * (start + bit)) as u32, K(1u128 << (shift + bit))));
                }
                entries.push((row, 2 * row + 1, K(0xabc0011223344556677)));
            }
            entries.sort_by_key(|&(r, c, _)| (r, c));
            SparseMat::from_entries(m, m, entries)
        };
        let base = R1cs::new(
            matrix(0, 64, 0),
            matrix(96, 128, 0),
            matrix(32, 64, 64),
            width,
            width - 1,
        )
        .unwrap();
        let rows: Vec<Vec<K>> = (0..q)
            .map(|_| {
                (0..width)
                    .map(|_| K(splitmix(&mut seed) as u128 & 1))
                    .collect()
            })
            .collect();
        let suffix: Vec<_> = (0..width)
            .map(|_| K(splitmix(&mut seed) as u128 & 1))
            .collect();
        let witness = WitnessBits::from_k_rows(&rows, width);
        let tau: Vec<_> = (0..log_q + log_m).map(|_| rand_f256(&mut seed)).collect();
        let flat: Vec<_> = (0..q)
            .flat_map(|u| {
                (0..m).map({
                    let rows = &rows;
                    let suffix = &suffix;
                    move |c| {
                        if c % 2 == 0 {
                            rows[u][c / 2]
                        } else {
                            suffix[c / 2]
                        }
                    }
                })
            })
            .collect();
        let mut reference = SparseOuter::new(flat, &base, log_q, tau.clone()).with_threads(2);
        let mut packed = SparseOuter::new_lazy(&witness, suffix, &base, log_q, tau).with_threads(3);
        assert!(packed.early_forms.is_some());
        let mut used = 0;
        for round in 0..log_q + log_m {
            used += usize::from(packed.early_forms_eligible());
            assert_eq!(
                reference.round_polynomial(),
                packed.round_polynomial(),
                "round{round}"
            );
            let challenge = rand_f256(&mut seed);
            reference.bind(challenge);
            packed.bind(challenge);
        }
        assert!(used >= 4);
        assert_eq!(reference.finish(), packed.finish());
    }

    #[test]
    fn fused_reuse_requires_same_witness_suffix_and_full_field_point() {
        let m = 32;
        let width = m / 2;
        let log_q = 3;
        let q = 1 << log_q;
        let mut seed = 0xb01d701u64;
        let matrix = SparseMat::from_entries(m, m, (0..m as u32).map(|r| (r, r, K::ONE)).collect());
        let base = R1cs::new(matrix.clone(), matrix.clone(), matrix, width, width - 1).unwrap();
        let rows: Vec<Vec<K>> = (0..q)
            .map(|_| {
                (0..width)
                    .map(|_| K(splitmix(&mut seed) as u128 & 1))
                    .collect()
            })
            .collect();
        let w1 = WitnessBits::from_k_rows(&rows, width);
        let mut other = rows.clone();
        other[0][0] = other[0][0] + K::ONE;
        let w2 = WitnessBits::from_k_rows(&other, width);
        let suffix = vec![K::ONE; width];
        let tau: Vec<_> = (0..log_q + base.log_m)
            .map(|_| rand_f256(&mut seed))
            .collect();
        for scenario in 0..3 {
            let second = if scenario == 0 { &w2 } else { &w1 };
            let mut second_suffix = suffix.clone();
            if scenario == 2 {
                second_suffix[0] = second_suffix[0] + K::ONE;
            }
            let mut sa = SparseOuter::new_lazy(&w1, suffix.clone(), &base, log_q, tau.clone());
            let mut sb =
                SparseOuter::new_lazy(second, second_suffix.clone(), &base, log_q, tau.clone());
            let mut fa = SparseOuter::new_lazy(&w1, suffix.clone(), &base, log_q, tau.clone());
            let mut fb =
                SparseOuter::new_lazy(second, second_suffix.clone(), &base, log_q, tau.clone());
            for round in 0..log_q + base.log_m {
                let (a, b) = (sa.round_polynomial(), sb.round_polynomial());
                let (c, d) = fa.round_polynomial_pair(&mut fb);
                assert_eq!((a, b), (c, d));
                let ra = rand_f256(&mut seed);
                let rb = if scenario == 1 && round == 0 {
                    ra + F256 {
                        lo: K::ZERO,
                        hi: K::ONE,
                    }
                } else {
                    ra
                };
                sa.bind(ra);
                fa.bind(ra);
                sb.bind(rb);
                fb.bind(rb);
            }
        }
    }
    #[test]
    fn full_cube_zero_audit_retains_booleanity_and_last_block_faults() {
        let (log_q, log_m) = (8usize, 5usize);
        let (q, m) = (1usize << log_q, 1usize << log_m);
        let width = m / 2;
        let a = vec![
            (0, 0, K::ONE),
            (0, 2, K::ONE),
            (2, 0, K::ONE),
            (3, 4, K::ONE),
            (5, 10, K::ONE),
            (6, 12, K::ONE),
        ];
        let b = vec![
            (0, 1, K::ONE),
            (1, 0, K::ONE),
            (2, 0, K::ONE),
            (3, 4, K::ONE),
            (4, 0, K::ONE),
            (5, 0, K::ONE),
            (6, 0, K::ONE),
        ];
        let c = vec![
            (0, 0, K::ONE),
            (0, 2, K::ONE),
            (2, 0, K::ONE),
            (3, 4, K::ONE),
            (4, 8, K::ONE),
            (5, 0, K::ONE),
        ];
        let base = R1cs::new(
            SparseMat::from_entries(m, m, a),
            SparseMat::from_entries(m, m, b),
            SparseMat::from_entries(m, m, c),
            width,
            width - 1,
        )
        .unwrap();
        let rows: Vec<Vec<K>> = (0..q)
            .map(|u| {
                let mut r = vec![K::ZERO; width];
                r[0] = K((u & 1) as u128);
                r[1] = K(((u >> 1) & 1) as u128);
                r[2] = K((u < 128) as u128);
                r[4] = K((u == q - 1) as u128);
                r[5] = K::ONE;
                r
            })
            .collect();
        let witness = WitnessBits::from_k_rows(&rows, width);
        let mut suffix = vec![K::ZERO; width];
        suffix[0] = K::ONE;
        let mut seed = 0x70c0be1u64;
        let tau: Vec<_> = (0..log_q + log_m).map(|_| rand_f256(&mut seed)).collect();
        let flat: Vec<_> = (0..q)
            .flat_map(|u| {
                (0..m).map({
                    let rows = &rows;
                    let suffix = &suffix;
                    move |col| {
                        if col % 2 == 0 {
                            rows[u][col / 2]
                        } else {
                            suffix[col / 2]
                        }
                    }
                })
            })
            .collect();
        let mut reference = SparseOuter::new(flat, &base, log_q, tau.clone());
        let mut packed = SparseOuter::new_lazy(&witness, suffix.clone(), &base, log_q, tau.clone())
            .with_threads(3);
        let mut single = SparseOuter::new_lazy(&witness, suffix, &base, log_q, tau).with_threads(1);
        for round in 0..log_q + log_m {
            let expected = reference.round_polynomial();
            assert_eq!(packed.round_polynomial(), expected);
            assert_eq!(single.round_polynomial(), expected);
            if round == 0 {
                assert_eq!(packed.instance_rows, vec![2, 3, 4]);
                assert_eq!(single.instance_rows, vec![2, 3, 4]);
                assert_eq!(packed.union_rows.len(), 7);
            }
            let challenge = rand_f256(&mut seed);
            reference.bind(challenge);
            packed.bind(challenge);
            single.bind(challenge);
        }
        assert_eq!(reference.finish(), packed.finish());
        assert_eq!(reference.finish(), single.finish());
    }
}
```
