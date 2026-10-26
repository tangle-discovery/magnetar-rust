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

/// One matvec value at a row in K: sum of val·zbit over the row's entries
/// (z is bit-valued at level 0, so products are val or 0 — exact
/// conditional adds, identical to the materialized matvec).
#[inline]
fn lin_row_k(
    ents: &[(u32, u32, K)],
    from: usize,
    to: usize,
    u: usize,
    view: &ZLazy<'_>,
    suffix_k: &[K],
) -> K {
    let mut acc = K::ZERO;
    for idx in from..to {
        let &(_, c, val) = &ents[idx];
        if zbit_at(view, suffix_k, u, c as usize) == 1 {
            acc = acc + val;
        }
    }
    acc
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
        SparseOuter {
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
        let union = &self.union_rows;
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
                            let mut lin_bit = |k: usize, r: usize, u: usize| -> u8 {
                                let ents = mats[k];
                                let mut b = 0u8;
                                for idx in row_start[k][r] as usize..row_start[k][r + 1] as usize {
                                    let &(_, c, val) = &ents[idx];
                                    if val.0 & 1 == 1 && zbit_at(view, suffix_k, u, c as usize) == 1
                                    {
                                        b ^= 1;
                                    }
                                }
                                b
                            };
                            for u2 in start..end {
                                let (u0, u1) = (2 * u2, 2 * u2 + 1);
                                let (mut g0, mut g1, mut g2) = (F256::ZERO, F256::ZERO, F256::ZERO);
                                for &rho in union.iter() {
                                    let r = rho as usize;
                                    let a0 = lin_bit(0, r, u0);
                                    let b0 = lin_bit(1, r, u0);
                                    let c0 = lin_bit(2, r, u0);
                                    let a1 = lin_bit(0, r, u1);
                                    let b1 = lin_bit(1, r, u1);
                                    let c1 = lin_bit(2, r, u1);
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
                            for u2 in start..end {
                                let (u0, u1) = (2 * u2, 2 * u2 + 1);
                                let (mut g0, mut g1, mut g2) = (F256::ZERO, F256::ZERO, F256::ZERO);
                                for &rho in union.iter() {
                                    let r = rho as usize;
                                    let a0 = lin_row_k(
                                        mats[0],
                                        row_start[0][r] as usize,
                                        row_start[0][r + 1] as usize,
                                        u0,
                                        view,
                                        suffix_k,
                                    );
                                    let b0 = lin_row_k(
                                        mats[1],
                                        row_start[1][r] as usize,
                                        row_start[1][r + 1] as usize,
                                        u0,
                                        view,
                                        suffix_k,
                                    );
                                    let c0 = lin_row_k(
                                        mats[2],
                                        row_start[2][r] as usize,
                                        row_start[2][r + 1] as usize,
                                        u0,
                                        view,
                                        suffix_k,
                                    );
                                    let a1 = lin_row_k(
                                        mats[0],
                                        row_start[0][r] as usize,
                                        row_start[0][r + 1] as usize,
                                        u1,
                                        view,
                                        suffix_k,
                                    );
                                    let b1 = lin_row_k(
                                        mats[1],
                                        row_start[1][r] as usize,
                                        row_start[1][r + 1] as usize,
                                        u1,
                                        view,
                                        suffix_k,
                                    );
                                    let c1 = lin_row_k(
                                        mats[2],
                                        row_start[2][r] as usize,
                                        row_start[2][r + 1] as usize,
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

/// [DIET#12] FUSED twin instance round for the two Virtual-Spartan
/// outer engines (virtual.rs runs Rel::Bin and Rel::Fld in lockstep).
/// Both engines share ONE z view — the same bit-packed W and the same
/// uniform (1, x) suffix — and, because instance-coordinate rounds bind
/// ONE shared challenge, identical fold weights; but each engine's
/// `instance_round_lazy` re-derived every pair's two folded z rows from
/// the bits (`xor_row_into` folds, a constant `2^s * w_vars` bit-ops
/// per round per engine) for per-relation matvec loops alone. This
/// driver walks the bits ONCE and feeds both engines' row loops:
///
/// - BIT-IDENTICAL to running each engine's `instance_round_lazy`
///   solo: the shared rows are the same pure function of
///   (view, level, block) both engines computed, and each engine's
///   g0/g1/g2 accumulation is untouched (pinned by
///   `sparse_outer_twin_fused_matches_pair`; e2e by the byte-identity
///   gate).
/// - Fixed chunk boundaries and char-2 partial reduction keep both
///   messages bit-identical for any thread count.
/// - Only level >= 1 rounds have block folds to share; level 0 (raw
///   bit reads inside the per-entry loops) stays on the solo path.
pub(crate) fn instance_round_lazy_twin(
    a: &SparseOuter,
    b: &SparseOuter,
    q_rem: usize,
    m: usize,
) -> ([F256; 4], [F256; 4]) {
    let (view_a, view_b) = match (&a.src, &b.src) {
        (Src::Lazy(va), Src::Lazy(vb)) => (va, vb),
        _ => unreachable!("twin lazy round on a non-lazy source"),
    };
    // Fusion preconditions: the two engines walk the SAME z (one W view,
    // one suffix table, one shared instance-challenge sequence) — then
    // the shared walk equals each engine's own walk exactly.
    assert!(
        std::ptr::eq(view_a.witness(), view_b.witness()),
        "twin engines share one W view"
    );
    assert_eq!(
        view_a.suffix(),
        view_b.suffix(),
        "twin engines share one suffix"
    );
    assert_eq!(
        view_a.challenges(),
        view_b.challenges(),
        "twin engines share one instance-challenge sequence"
    );
    let level = view_a.level();
    debug_assert_eq!(level, view_b.level());
    debug_assert!(level >= 1, "level-0 rounds stay on the solo path");
    let uk = view_a.log_q() - level;
    debug_assert_eq!(uk, q_rem.trailing_zeros() as usize);
    // Per-engine small tables (cheap serial scans — same as solo).
    let erho_a = a.eq_rho_table(uk, m);
    let erho_b = b.eq_rho_table(uk, m);
    let mk_eu = |eng: &SparseOuter| {
        let mut eu = vec![F256::ZERO; q_rem];
        eu[0] = F256::ONE;
        let mut l = 1usize;
        for j in 0..uk {
            let tj = eng.tau[j];
            for q in 0..l {
                let h = eu[q].mul(tj);
                eu[q + l] = h;
                eu[q] = eu[q].add(h);
            }
            l *= 2;
        }
        eu
    };
    let eu_a = mk_eu(a);
    let eu_b = mk_eu(b);
    let pairs = q_rem / 2;
    let threads = a.threads.min(b.threads).min(pairs.max(1));
    // 8 partial slots per thread: [0..4) engine a, [4..8) engine b.
    let mut partials = vec![F256::ZERO; 8 * threads];
    let eqw = view_a.eq_weights();
    let w_vars = a.base.w_vars;
    debug_assert_eq!(b.base.w_vars, w_vars);
    // One suffix_f serves both lin sides (the suffixes were asserted
    // equal above — both engines hold the same (1, x) bits).
    let suffix_f: Vec<F256> = view_a.suffix().iter().map(|&k| F256::from_k(k)).collect();
    let mats_a = [&a.base.a.entries, &a.base.b.entries, &a.base.c.entries];
    let mats_b = [&b.base.a.entries, &b.base.b.entries, &b.base.c.entries];
    let (rs_a, rs_b) = (&a.row_start, &b.row_start);
    let (union_a, union_b) = (&a.union_rows, &b.union_rows);
    let (bm_a, bm_b) = (a.bool_mats, b.bool_mats);
    let clen = pairs.div_ceil(threads).max(1);
    let blocks: Vec<&mut [F256]> = partials.chunks_mut(8).collect();
    let vsr2 = std::env::var("MAGNETAR_VSR").as_deref() == Ok("2");
    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for (c, slot) in blocks.into_iter().enumerate() {
            let (pa, pb) = slot.split_at_mut(4);
            let (erho_a, erho_b) = (&erho_a, &erho_b);
            let (eu_a, eu_b) = (&eu_a, &eu_b);
            let (eqw, suffix_f) = (&eqw, &suffix_f);
            handles.push(s.spawn(move || {
                let start = c * clen;
                let end = ((c + 1) * clen).min(pairs);
                if start >= end {
                    return;
                }
                let (mut ra, mut rb) = (vec![F256::ZERO; w_vars], vec![F256::ZERO; w_vars]);
                // THE shared z-walk (was duplicated per engine): the
                // eq-weighted masked-XOR fold of each pair's two
                // blocks of 2^level instance bit rows.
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
                        view_a.xor_row_into(u0 + i, wgt, row);
                    }
                };
                let (mut tacc, mut tlin_a, mut tlin_b) = (0u128, 0u128, 0u128);
                for u2 in start..end {
                    let ta = std::time::Instant::now();
                    accum(2 * u2, &mut ra);
                    accum(2 * u2 + 1, &mut rb);
                    let tb = std::time::Instant::now();
                    tacc += (tb - ta).as_nanos();
                    // Engine a: per-relation matvec rows over ITS union
                    // of nonzero rows, consuming the shared folded rows.
                    {
                        let (mut g0, mut g1, mut g2) = (F256::ZERO, F256::ZERO, F256::ZERO);
                        for &rho in union_a.iter() {
                            let r = rho as usize;
                            let a0 = lin_row_f(
                                mats_a[0],
                                rs_a[0][r] as usize,
                                rs_a[0][r + 1] as usize,
                                &ra,
                                suffix_f,
                                bm_a[0],
                            );
                            let b0 = lin_row_f(
                                mats_a[1],
                                rs_a[1][r] as usize,
                                rs_a[1][r + 1] as usize,
                                &ra,
                                suffix_f,
                                bm_a[1],
                            );
                            let c0 = lin_row_f(
                                mats_a[2],
                                rs_a[2][r] as usize,
                                rs_a[2][r + 1] as usize,
                                &ra,
                                suffix_f,
                                bm_a[2],
                            );
                            let a1 = lin_row_f(
                                mats_a[0],
                                rs_a[0][r] as usize,
                                rs_a[0][r + 1] as usize,
                                &rb,
                                suffix_f,
                                bm_a[0],
                            );
                            let b1 = lin_row_f(
                                mats_a[1],
                                rs_a[1][r] as usize,
                                rs_a[1][r + 1] as usize,
                                &rb,
                                suffix_f,
                                bm_a[1],
                            );
                            let c1 = lin_row_f(
                                mats_a[2],
                                rs_a[2][r] as usize,
                                rs_a[2][r + 1] as usize,
                                &rb,
                                suffix_f,
                                bm_a[2],
                            );
                            let p0 = a0.mul(b0);
                            let p1 = a1.mul(b1);
                            let cx = a0.add(a1).mul(b0.add(b1));
                            let h0 = p0.add(c0);
                            let h1 = cx.add(p0).add(p1).add(c0).add(c1);
                            let h2 = cx;
                            let er = erho_a[r];
                            g0 = g0.add(er.mul(h0));
                            g1 = g1.add(er.mul(h1));
                            g2 = g2.add(er.mul(h2));
                        }
                        pair_scaled_from_g(pa, eu_a[2 * u2], eu_a[2 * u2 + 1], g0, g1, g2);
                        let tc = std::time::Instant::now();
                        tlin_a += (tc - tb).as_nanos();
                        // Engine b: same shared rows, ITS matrices.
                        let (mut g0, mut g1, mut g2) = (F256::ZERO, F256::ZERO, F256::ZERO);
                        for &rho in union_b.iter() {
                            let r = rho as usize;
                            let a0 = lin_row_f(
                                mats_b[0],
                                rs_b[0][r] as usize,
                                rs_b[0][r + 1] as usize,
                                &ra,
                                suffix_f,
                                bm_b[0],
                            );
                            let b0 = lin_row_f(
                                mats_b[1],
                                rs_b[1][r] as usize,
                                rs_b[1][r + 1] as usize,
                                &ra,
                                suffix_f,
                                bm_b[1],
                            );
                            let c0 = lin_row_f(
                                mats_b[2],
                                rs_b[2][r] as usize,
                                rs_b[2][r + 1] as usize,
                                &ra,
                                suffix_f,
                                bm_b[2],
                            );
                            let a1 = lin_row_f(
                                mats_b[0],
                                rs_b[0][r] as usize,
                                rs_b[0][r + 1] as usize,
                                &rb,
                                suffix_f,
                                bm_b[0],
                            );
                            let b1 = lin_row_f(
                                mats_b[1],
                                rs_b[1][r] as usize,
                                rs_b[1][r + 1] as usize,
                                &rb,
                                suffix_f,
                                bm_b[1],
                            );
                            let c1 = lin_row_f(
                                mats_b[2],
                                rs_b[2][r] as usize,
                                rs_b[2][r + 1] as usize,
                                &rb,
                                suffix_f,
                                bm_b[2],
                            );
                            let p0 = a0.mul(b0);
                            let p1 = a1.mul(b1);
                            let cx = a0.add(a1).mul(b0.add(b1));
                            let h0 = p0.add(c0);
                            let h1 = cx.add(p0).add(p1).add(c0).add(c1);
                            let h2 = cx;
                            let er = erho_b[r];
                            g0 = g0.add(er.mul(h0));
                            g1 = g1.add(er.mul(h1));
                            g2 = g2.add(er.mul(h2));
                        }
                        pair_scaled_from_g(pb, eu_b[2 * u2], eu_b[2 * u2 + 1], g0, g1, g2);
                        tlin_b += (std::time::Instant::now() - tc).as_nanos();
                    }
                }
                if vsr2 {
                    eprintln!(
                        "[vsr] twin lvl{} accum={:.3}s linA={:.3}s linB={:.3}s",
                        level,
                        tacc as f64 / 1e9,
                        tlin_a as f64 / 1e9,
                        tlin_b as f64 / 1e9
                    );
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }
    });
    let (mut acc_a, mut acc_b) = ([F256::ZERO; 4], [F256::ZERO; 4]);
    for c in 0..threads {
        for t in 0..4 {
            acc_a[t] = acc_a[t].add(partials[c * 8 + t]);
            acc_b[t] = acc_b[t].add(partials[c * 8 + 4 + t]);
        }
    }
    (acc_a, acc_b)
}

/// [DIET#12] Twin round-polynomial driver: both lazy engines are in the
/// instance phase — compute BOTH round polynomials with ONE shared z
/// walk (level >= 1 fused; level 0 on today's exact solo path), mirroring
/// `round_polynomial`'s instance branch per engine (vandermonde over the
/// four evals). Row and terminal rounds stay on the per-engine path.
pub(crate) fn round_polynomial_twin(
    a: &mut SparseOuter,
    b: &mut SparseOuter,
) -> (Vec<F256>, Vec<F256>) {
    let len = a.cur_len();
    let m = a.base.m();
    debug_assert!(len > 1, "no twin round at the terminal");
    debug_assert!(len > m, "twin round only covers the instance phase");
    debug_assert_eq!(b.cur_len(), len);
    debug_assert_eq!(b.base.m(), m);
    let level = match (&a.src, &b.src) {
        (Src::Lazy(va), Src::Lazy(_)) => va.level(),
        _ => unreachable!("twin round on a non-lazy source"),
    };
    let t0 = std::time::Instant::now();
    let (ea, eb) = if level == 0 {
        // Raw bit reads live inside the per-entry loops — no block
        // folds to share; keep the solo path byte-for-byte.
        (
            a.instance_round_lazy(len / m, m),
            b.instance_round_lazy(len / m, m),
        )
    } else {
        instance_round_lazy_twin(a, b, len / m, m)
    };
    if vsr_enabled() {
        eprintln!(
            "[vsr] instance*twin {:>9} {:>9.3} s",
            len,
            t0.elapsed().as_secs_f64()
        );
    }
    (vandermonde_pub(&ea), vandermonde_pub(&eb))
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

    /// [DIET#12 pin] The FUSED twin instance rounds must be
    /// BIT-IDENTICAL to running each lazy engine SOLO: same W bits and
    /// suffix, DIFFERENT matrices and tau per engine (the dual Bin/Fld
    /// shape — a all-bool, b mixed), shared instance-round challenges
    /// and separate row-round challenges (the virtual.rs lockstep
    /// contract). One shape runs the twin at a DIFFERENT thread count
    /// than the solo pair: char-2 partial reduction makes both messages
    /// thread-count invariant.
    #[test]
    fn sparse_outer_twin_fused_matches_pair() {
        let mut s = 0xD1E7_0026u64;
        for (log_q, log_m, twin_threads) in [(2usize, 5usize, 2usize), (3, 6, 3), (5, 8, 2)] {
            let q = 1usize << log_q;
            let m = 1usize << log_m;
            let w_vars = m / 2;
            // Engine a: ALL-BOOL matrices (Bin-like). Engine b: mixed
            // 0/1 and general coefficients (Fld-like).
            let mk_bool = |s: &mut u64| -> SparseMat {
                let mut ents = Vec::new();
                for row in 0..m as u32 {
                    for _ in 0..2 {
                        let col = (splitmix(s) % m as u64) as u32;
                        let v = K(splitmix(s) as u128 & 1);
                        if v != K::ZERO {
                            ents.push((row, col, v));
                        }
                    }
                }
                ents.sort_by_key(|&(r, c, _)| (r, c));
                ents.dedup_by_key(|&mut (r, c, _)| (r, c));
                SparseMat::from_entries(m, m, ents)
            };
            let mk_mixed = |s: &mut u64| -> SparseMat {
                let mut ents = Vec::new();
                for row in 0..m as u32 {
                    for _ in 0..2 {
                        let col = (splitmix(s) % m as u64) as u32;
                        let v = if splitmix(s) & 1 == 1 {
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
            let base_a = R1cs::new(
                mk_bool(&mut s),
                mk_bool(&mut s),
                mk_bool(&mut s),
                w_vars,
                w_vars - 1,
            )
            .unwrap();
            let base_b = R1cs::new(
                mk_mixed(&mut s),
                mk_mixed(&mut s),
                mk_mixed(&mut s),
                w_vars,
                w_vars - 1,
            )
            .unwrap();
            // Shared bit witness + ONE suffix table (protocol contract).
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
            let tau_a: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
            let tau_b: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
            let rinst: Vec<F256> = (0..log_q).map(|_| rand_f256(&mut s)).collect();
            let rrow_a: Vec<F256> = (0..log_m).map(|_| rand_f256(&mut s)).collect();
            let rrow_b: Vec<F256> = (0..log_m).map(|_| rand_f256(&mut s)).collect();

            let mut solo_a =
                SparseOuter::new_lazy(&w_bits, suffix.clone(), &base_a, log_q, tau_a.clone())
                    .with_threads(2);
            let mut solo_b =
                SparseOuter::new_lazy(&w_bits, suffix.clone(), &base_b, log_q, tau_b.clone())
                    .with_threads(2);
            let mut twin_a =
                SparseOuter::new_lazy(&w_bits, suffix.clone(), &base_a, log_q, tau_a.clone())
                    .with_threads(twin_threads);
            let mut twin_b =
                SparseOuter::new_lazy(&w_bits, suffix.clone(), &base_b, log_q, tau_b.clone())
                    .with_threads(twin_threads);
            for i in 0..n {
                let (pa, pb) = if i < log_q {
                    round_polynomial_twin(&mut twin_a, &mut twin_b)
                } else {
                    (twin_a.round_polynomial(), twin_b.round_polynomial())
                };
                let qa = solo_a.round_polynomial();
                let qb = solo_b.round_polynomial();
                assert_eq!(pa, qa, "twin A round {i} (log_q {log_q}, log_m {log_m})");
                assert_eq!(pb, qb, "twin B round {i} (log_q {log_q}, log_m {log_m})");
                if i < log_q {
                    // Instance rounds bind ONE shared challenge (the
                    // contract that makes the z-walks identical).
                    let r = rinst[i];
                    solo_a.bind(r);
                    solo_b.bind(r);
                    twin_a.bind(r);
                    twin_b.bind(r);
                } else {
                    let (ra, rb) = (rrow_a[i - log_q], rrow_b[i - log_q]);
                    solo_a.bind(ra);
                    twin_a.bind(ra);
                    solo_b.bind(rb);
                    twin_b.bind(rb);
                }
            }
            assert_eq!(solo_a.eq_scalar(), twin_a.eq_scalar(), "eq scalar A");
            assert_eq!(solo_b.eq_scalar(), twin_b.eq_scalar(), "eq scalar B");
            assert_eq!(solo_a.finish(), twin_a.finish(), "terminals A");
            assert_eq!(solo_b.finish(), twin_b.finish(), "terminals B");
            assert_eq!(solo_a.take_folded_z(), twin_a.take_folded_z(), "folded z A");
            assert_eq!(solo_b.take_folded_z(), twin_b.take_folded_z(), "folded z B");
        }
    }
}
