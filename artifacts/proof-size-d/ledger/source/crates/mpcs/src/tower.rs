//! mpcs::tower — Artin–Schreier tower basis for the RS domains (design §1).
//!
//! tau_0 = 1; for k >= 1 pick the FIRST e in V_k (V_k-index order) such that
//! X^2 + X = e has a solution tau_k outside V_k (deterministic first-fit, OnceLock
//! cached). Then tau_k^2 = tau_k + e_k with e_k in V_k, so squaring maps V_k into
//! V_k; dimensions force equality (Frobenius-stable chain).
//!
//! Domain D_k = V_k with index j <-> sum_i bit_i(j) * tau_i (bit 0 = tau_0).
//! Vanishing polynomial g_k(X) = prod_{v in V_k}(X + v) is 2-linearized:
//! g_k(X) = sum_j gamma_{k,j} X^{2^j}; W_k = prod of nonzero elements of V_k.

use mfield::K;

/// Squaring as a GF(2)-linear map on the packing-basis u128.
pub fn frob1_pub(v: u128) -> u128 {
    K(v).square().0
}

use frob1_pub as frob1;
use std::collections::HashMap;
use std::sync::OnceLock;

/// Largest k for which full point tables / permutation tables are cached.
const CACHE_MAX: u32 = 17;

struct TowerData {
    tau: [K; 128],
    e: [K; 128],   // tau_k^2 = tau_k + e_k, e_k in V_k
    tr_mask: u128, // absolute trace of x = parity(x & tr_mask)
    w: [K; 129],   // W_0 .. W_128
}

static TOWER: OnceLock<TowerData> = OnceLock::new();
static G_SPARSE: OnceLock<Vec<Vec<(u32, K)>>> = OnceLock::new();
static POINTS: OnceLock<Vec<Option<Vec<K>>>> = OnceLock::new();
static INDEX_MAPS: OnceLock<Vec<Option<HashMap<u128, u32>>>> = OnceLock::new();

fn tower() -> &'static TowerData {
    TOWER.get_or_init(build_tower)
}

/// The embedded tower constants (tau, e, W, tr_mask) — the deterministic
/// output of `build_tower_algo`, snapshotted so the verifier does not pay
/// the construction's first-fit search (O(2^20) point scans, ~76 ms) on
/// every process. `tower_constants_match_algorithm` pins the snapshot to
/// the algorithm bit-for-bit.
mod consts {
    use mfield::K;
    include!("tower_consts.rs");
}

fn build_tower() -> TowerData {
    let hex128 = |s: &str| -> u128 { u128::from_str_radix(s, 16).unwrap() };
    let mut tau = [K::ZERO; 128];
    let mut e = [K::ZERO; 128];
    let mut w = [K::ZERO; 129];
    for k in 0..128 {
        tau[k] = K(hex128(consts::TAU[k]));
        e[k] = K(hex128(consts::E[k]));
    }
    for k in 0..129 {
        w[k] = K(hex128(consts::W[k]));
    }
    TowerData {
        tau,
        e,
        tr_mask: hex128(consts::TR_MASK),
        w,
    }
}

/// Reduced-basis span over GF(2): pivot bit p stores a vector with MSB p.
struct Span {
    red: Vec<u128>,
}

impl Span {
    fn new() -> Self {
        Span {
            red: vec![0u128; 128],
        }
    }
    fn reduce(&self, mut v: u128) -> u128 {
        while v != 0 {
            let p = 127 - v.leading_zeros() as usize;
            if self.red[p] == 0 {
                break;
            }
            v ^= self.red[p];
        }
        v
    }
    fn contains(&self, v: u128) -> bool {
        self.reduce(v) == 0
    }
    fn insert(&mut self, v: u128) {
        let r = self.reduce(v);
        if r != 0 {
            let p = 127 - r.leading_zeros() as usize;
            self.red[p] = r;
        }
    }
}

/// Absolute trace to GF(2), as a GF(2)-linear functional in the packing basis.
pub fn trace(x: K) -> u8 {
    (x.0 & tower().tr_mask).count_ones() as u8 & 1
}

/// Solve X^2 + X = e over K by GF(2) Gaussian elimination.
/// Returns None when e is not in the image (trace(e) = 1).
pub fn solve_as(e: K) -> Option<K> {
    // Columns of the AS map in the packing basis: col j = beta_j^2 + beta_j.
    let mut cols = [0u128; 128];
    for j in 0..128usize {
        let b = 1u128 << j;
        cols[j] = frob1(b) ^ b;
    }
    // Rows of the system: row i = (coefficients over x_j, rhs bit).
    let mut rows: Vec<(u128, u8)> = (0..128)
        .map(|i| {
            let mut coeffs = 0u128;
            for j in 0..128usize {
                if (cols[j] >> i) & 1 == 1 {
                    coeffs |= 1u128 << j;
                }
            }
            (coeffs, ((e.0 >> i) & 1) as u8)
        })
        .collect();
    // Forward elimination with pivots on x_j.
    let mut used = [false; 128];
    let mut pivots: Vec<(usize, usize)> = Vec::new(); // (col, row)
    for col in 0..128usize {
        let mut pr = None;
        for (ri, r) in rows.iter().enumerate() {
            if !used[ri] && (r.0 >> col) & 1 == 1 {
                pr = Some(ri);
                break;
            }
        }
        let Some(pr) = pr else { continue };
        used[pr] = true;
        let prow = rows[pr];
        for (ri, r) in rows.iter_mut().enumerate() {
            if ri != pr && (r.0 >> col) & 1 == 1 {
                *r = (r.0 ^ prow.0, r.1 ^ prow.1);
            }
        }
        pivots.push((col, pr));
    }
    // Consistency: rows with all-zero coefficients must have rhs 0.
    for r in &rows {
        if r.0 == 0 && r.1 == 1 {
            return None;
        }
    }
    // Back substitution (free vars = 0). Process pivots in reverse.
    let mut x = 0u128;
    for &(col, ri) in pivots.iter().rev() {
        let (coeffs, rhs) = rows[ri];
        // sum over already-fixed vars + free vars (0).
        let mut acc = rhs;
        let higher = if col == 127 {
            0u128
        } else {
            !((1u128 << (col + 1)) - 1)
        };
        let mut m = coeffs & higher; // only higher cols can be set in x
        m &= x;
        acc ^= m.count_ones() as u8 & 1;
        if acc == 1 {
            x |= 1u128 << col;
        }
    }
    Some(K(x))
}

fn build_tower_algo() -> TowerData {
    // Trace mask: tr(beta_j) = sum_{i<128} beta_j^{2^i} in {0,1}.
    let mut tr_mask = 0u128;
    for j in 0..128usize {
        let mut v = 1u128 << j;
        let mut acc = 0u128;
        for _ in 0..128 {
            acc ^= v;
            v = frob1(v);
        }
        debug_assert!(acc >> 1 == 0);
        tr_mask |= acc << j;
    }

    let mut tau = [K::ZERO; 128];
    let mut e = [K::ZERO; 128];
    tau[0] = K::ONE; // tau_0 = 1; 1^2 = 1 + 0
    e[0] = K::ZERO;

    let mut as_span = Span::new(); // span{e_1..e_{k-1}} = AS(V_k)
    let mut v_span = Span::new(); // span{tau_0..tau_{k-1}} = V_k
    v_span.insert(1);

    // point of V_k by index (no cached tables during construction).
    let point_of = |k: usize, j: u64, tau: &[K; 128]| -> u128 {
        let mut v = 0u128;
        for i in 0..k {
            if (j >> i) & 1 == 1 {
                v ^= tau[i].0;
            }
        }
        v
    };

    const BRUTE_MAX: usize = 20;

    for k in 1..128usize {
        let chosen = if k <= BRUTE_MAX {
            // Literal first-fit: first e in V_k-index order with a solution outside V_k.
            let mut found = None;
            for j in 0..(1u64 << k) {
                let ev = point_of(k, j, &tau);
                if (ev & tr_mask).count_ones() & 1 == 1 {
                    continue; // no solution in K
                }
                if as_span.contains(ev) {
                    continue; // every solution lies in V_k
                }
                found = Some(ev);
                break;
            }
            found.expect("first-fit search found nothing (tower broken)")
        } else {
            // Fast path: trace vanishes on V_k (invariant, asserted below), so the
            // valid set is exactly V_k minus span{e_1..e_{k-1}}; its lowest V_k-index
            // element is tau_{i0} with i0 the least index outside that span.
            let mut i0 = None;
            for i in 0..k {
                if !as_span.contains(tau[i].0) {
                    i0 = Some(i);
                    break;
                }
            }
            tau[i0.expect("span filled V_k (tower broken)")].0
        };
        let e_k = K(chosen);
        let tau_k = solve_as(e_k).expect("solvable by construction");
        // Invariants.
        assert_eq!(tau_k.square(), tau_k + e_k, "AS relation at level {k}");
        assert!(!v_span.contains(tau_k.0), "tau_{k} must lie outside V_{k}");
        if k < 127 {
            assert!(
                (tau_k.0 & tr_mask).count_ones() & 1 == 0,
                "trace(tau_{k}) must vanish for the tower to continue"
            );
        }
        tau[k] = tau_k;
        e[k] = e_k;
        as_span.insert(e_k.0);
        v_span.insert(tau_k.0);
    }

    // Sparse g coefficients (needs tau only). g_0 = X.
    let g_sparse = build_g_sparse(&tau);
    // W_0 = 1; W_{k+1} = W_k * g_k(tau_k).
    let mut w = [K::ZERO; 129];
    w[0] = K::ONE;
    for k in 0..128usize {
        let gk = g_sparse_eval(&g_sparse[k], tau[k]);
        w[k + 1] = w[k].mul(gk);
    }

    TowerData { tau, e, tr_mask, w }
}

fn build_g_sparse(tau: &[K; 128]) -> Vec<Vec<(u32, K)>> {
    let mut out: Vec<Vec<(u32, K)>> = Vec::with_capacity(129);
    out.push(vec![(0u32, K::ONE)]); // g_0(X) = X
    for k in 0..128usize {
        let prev = &out[k];
        // c_k = g_k(tau_k)
        let mut c = K::ZERO;
        for &(j, g) in prev {
            let mut t = tau[k];
            for _ in 0..j {
                t = K(frob1(t.0));
            }
            c = c + t.mul(g);
        }
        // g_{k+1} = g_k^2 + c_k * g_k  (compose with square, then scale).
        let mut next: Vec<(u32, K)> = Vec::with_capacity(prev.len() * 2);
        for &(j, g) in prev {
            next.push((j + 1, g.square()));
            next.push((j, c.mul(g)));
        }
        next.sort_by_key(|&(j, _)| j);
        let mut merged: Vec<(u32, K)> = Vec::with_capacity(next.len());
        for (j, g) in next {
            if let Some(last) = merged.last_mut() {
                if last.0 == j {
                    last.1 = last.1 + g;
                    continue;
                }
            }
            merged.push((j, g));
        }
        out.push(merged);
    }
    out
}

fn g_sparse_eval(sp: &[(u32, K)], x: K) -> K {
    let mut acc = K::ZERO;
    // Frobenius powers of x, iterated up to the max j needed.
    let maxj = sp.last().map(|&(j, _)| j).unwrap_or(0);
    let mut pw = vec![K::ZERO; (maxj + 1) as usize];
    pw[0] = x;
    for i in 1..pw.len() {
        pw[i] = K(frob1(pw[i - 1].0));
    }
    for &(j, g) in sp {
        acc = acc + pw[j as usize].mul(g);
    }
    acc
}

/// Sparse linearized representation of g_k: g_k(X) = sum_j gamma_j X^{2^j}.
pub fn g_sparse(k: u32) -> &'static [(u32, K)] {
    let all = G_SPARSE.get_or_init(|| build_g_sparse(&tower().tau));
    &all[k as usize]
}

/// Vanishing polynomial evaluation g_k(x) = prod_{v in V_k} (x + v).
pub fn g_eval(k: u32, x: K) -> K {
    g_sparse_eval(g_sparse(k), x)
}

/// W_k = prod of the nonzero elements of V_k.
pub fn w_const(k: u32) -> K {
    tower().w[k as usize]
}

/// tau_k.
pub fn tau(k: u32) -> K {
    tower().tau[k as usize]
}

/// e_k with tau_k^2 = tau_k + e_k (public for tests).
pub fn e_const(k: u32) -> K {
    tower().e[k as usize]
}

fn point_tables() -> &'static Vec<Option<Vec<K>>> {
    POINTS.get_or_init(|| {
        let t = tower();
        let mut all: Vec<Option<Vec<K>>> = Vec::with_capacity((CACHE_MAX + 1) as usize);
        all.push(None); // k = 0 unused as a table
        let mut cur = vec![K::ZERO]; // V_0 = {0}
        for k in 1..=CACHE_MAX {
            let mut next = Vec::with_capacity(cur.len() * 2);
            for &v in &cur {
                next.push(v);
            }
            for &v in &cur {
                next.push(v ^ t.tau[k as usize - 1]);
            }
            all.push(Some(next.clone()));
            cur = next;
        }
        all
    })
}

fn index_maps() -> &'static Vec<Option<HashMap<u128, u32>>> {
    INDEX_MAPS.get_or_init(|| {
        let tabs = point_tables();
        (0..=CACHE_MAX)
            .map(|k| {
                tabs[k as usize].as_ref().map(|pts| {
                    pts.iter()
                        .enumerate()
                        .map(|(i, &p)| (p.0, i as u32))
                        .collect::<HashMap<u128, u32>>()
                })
            })
            .collect()
    })
}

/// Domain point: index j -> sum_i bit_i(j) tau_i (bit 0 = tau_0).
pub fn point(k: u32, j: u64) -> K {
    assert!(k <= 128);
    if k <= CACHE_MAX {
        let tabs = point_tables();
        if let Some(pts) = &tabs[k as usize] {
            return pts[(j & ((1u64 << k) - 1)) as usize];
        }
    }
    let t = tower();
    let mut v = 0u128;
    for i in 0..k {
        if (j >> i) & 1 == 1 {
            v ^= t.tau[i as usize].0;
        }
    }
    K(v)
}

/// Full domain table for V_k (length 2^k).
pub fn points(k: u32) -> Vec<K> {
    assert!(k <= 128);
    if k <= CACHE_MAX {
        if let Some(pts) = &point_tables()[k as usize] {
            return pts.clone();
        }
    }
    (0..(1u64 << k)).map(|j| point(k, j)).collect()
}

/// V_k-index of x, or None if x is outside V_k.
pub fn index_of(k: u32, x: K) -> Option<u64> {
    if k <= CACHE_MAX {
        if let Some(m) = &index_maps()[k as usize] {
            return m.get(&x.0).map(|&i| i as u64);
        }
    }
    let target = x.0;
    (0..(1u64 << k)).find(|&j| point(k, j).0 == target)
}

/// Frobenius permutation pi_k[j] = V_k-index of (point j)^2.
pub fn pi(k: u32) -> Vec<u32> {
    let pts = points(k);
    let mut map: HashMap<u128, u32> = HashMap::with_capacity(pts.len());
    for (i, &p) in pts.iter().enumerate() {
        map.insert(p.0, i as u32);
    }
    pts.iter().map(|&p| map[&frob1(p.0)]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn splitmix(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9E3779B97F4A7C15);
        let z = *s;
        let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB)
    }

    /// The embedded constants are EXACTLY the algorithmic construction:
    /// same tau, e, W and trace mask, bit for bit.
    #[test]
    fn tower_constants_match_algorithm() {
        let a = build_tower_algo();
        let t = tower();
        assert_eq!(a.tau, t.tau);
        assert_eq!(a.e, t.e);
        assert_eq!(a.w, t.w);
        assert_eq!(a.tr_mask, t.tr_mask);
    }

    fn rand_k(s: &mut u64) -> K {
        K(((splitmix(s) as u128) << 64) | splitmix(s) as u128)
    }

    #[test]
    fn vk_closed_under_squaring_and_distinct() {
        for k in 1..=8u32 {
            let pts = points(k);
            assert_eq!(pts.len(), 1 << k);
            let mut seen = std::collections::HashSet::new();
            for &p in &pts {
                assert!(seen.insert(p.0), "duplicate point in V_{k}");
                let sq = p.square();
                assert!(
                    index_of(k, sq).is_some(),
                    "square of {:032x} left V_{k}",
                    sq.0
                );
            }
        }
    }

    #[test]
    fn tau_not_in_vk() {
        for k in 1..=16u32 {
            assert!(
                index_of(k, tau(k)).is_none(),
                "tau_{k} must not be in V_{k}"
            );
            // AS relation with e_k in V_k
            let e = e_const(k);
            assert!(index_of(k, e).is_some(), "e_{k} must be in V_{k}");
            assert_eq!(tau(k).square(), tau(k) + e);
            assert_eq!(trace(tau(k)), 0, "trace(tau_{k}) must be 0");
        }
    }

    #[test]
    fn point_is_bijective_on_small_k() {
        for k in 0..=12u32 {
            let pts = points(k);
            let mut seen = std::collections::HashSet::with_capacity(pts.len());
            for (j, &p) in pts.iter().enumerate() {
                assert_eq!(point(k, j as u64), p);
                assert_eq!(index_of(k, p), Some(j as u64));
                assert!(seen.insert(p.0));
            }
        }
    }

    #[test]
    fn g_and_w_match_products() {
        let mut s = 42u64;
        for k in 0..=8u32 {
            let pts = points(k);
            // g_k vanishes on V_k
            for &p in &pts {
                assert!(g_eval(k, p).is_zero(), "g_{k}({:032x}) != 0", p.0);
            }
            // g_k(x) equals the product for random x
            for _ in 0..4 {
                let x = rand_k(&mut s);
                let mut prod = K::ONE;
                for &p in &pts {
                    prod = prod.mul(x + p);
                }
                assert_eq!(g_eval(k, x), prod, "g_{k} product mismatch");
            }
            // W_k = product of nonzero points
            let mut w = K::ONE;
            for &p in &pts {
                if !p.is_zero() {
                    w = w.mul(p);
                }
            }
            assert_eq!(w_const(k), w, "W_{k} mismatch");
        }
    }

    #[test]
    fn g_is_linearized() {
        let mut s = 7u64;
        for k in 1..=10u32 {
            for _ in 0..3 {
                let x = rand_k(&mut s);
                let y = rand_k(&mut s);
                assert_eq!(g_eval(k, x + y), g_eval(k, x) + g_eval(k, y));
            }
        }
    }

    #[test]
    fn first_fit_matches_literal_brute_force() {
        // Redo the literal search (with actual AS solves) and compare with the tower.
        let t = tower();
        for k in 1..=12usize {
            let mut as_span = Span::new();
            for i in 1..k {
                as_span.insert(t.e[i].0);
            }
            let mut brute = None;
            for j in 0..(1u64 << k) {
                let mut ev = 0u128;
                for i in 0..k {
                    if (j >> i) & 1 == 1 {
                        ev ^= t.tau[i].0;
                    }
                }
                if (ev & t.tr_mask).count_ones() & 1 == 1 {
                    continue;
                }
                if as_span.contains(ev) {
                    continue;
                }
                brute = Some(ev);
                break;
            }
            assert_eq!(brute, Some(t.e[k].0), "first-fit e_{k} mismatch");
            // The solution really is outside V_k.
            let x = solve_as(t.e[k]).unwrap();
            let mut v_span = Span::new();
            for i in 0..k {
                v_span.insert(t.tau[i].0);
            }
            assert!(!v_span.contains(x.0));
        }
    }

    #[test]
    fn trace_functional_matches_definition() {
        let mut s = 99u64;
        for _ in 0..4 {
            let x = rand_k(&mut s);
            let mut v = x.0;
            let mut acc = 0u128;
            for _ in 0..128 {
                acc ^= v;
                v = frob1(v);
            }
            debug_assert!(acc >> 1 == 0);
            assert_eq!(trace(x), (acc & 1) as u8);
        }
    }

    #[test]
    fn pi_is_permutation_and_squares_correctly() {
        for k in 1..=10u32 {
            let p = pi(k);
            let pts = points(k);
            let mut seen = vec![false; p.len()];
            for (j, &pj) in p.iter().enumerate() {
                assert!(!seen[pj as usize], "pi_{k} not injective");
                seen[pj as usize] = true;
                assert_eq!(pts[j].square(), pts[pj as usize]);
            }
        }
    }
}

#[cfg(test)]
mod gen_tool {
    use super::*;
    /// Regenerates src/tower_consts.rs from the algorithmic builder.
    /// Run with: cargo test -p mpcs --release gen_tower_snapshot -- --ignored --nocapture
    #[test]
    #[ignore]
    fn gen_tower_snapshot() {
        let d = build_tower_algo();
        let arr = |name: &str, v: &[K]| {
            format!(
                "pub(crate) const {name}: [&str; {}] = [\n{}];\n\n",
                v.len(),
                v.iter()
                    .map(|k| format!("    \"{:032x}\",\n", k.0))
                    .collect::<String>()
            )
        };
        let out = format!(
            "// Tower constants generated by build_tower_algo (tower.rs).\n// Pinned bit-for-bit by tower_constants_match_algorithm. DO NOT EDIT.\n\n{}{}{}pub(crate) const TR_MASK: &str = \"{:032x}\";\n",
            arr("TAU", &d.tau),
            arr("E", &d.e),
            arr("W", &d.w),
            d.tr_mask
        );
        std::fs::write(
            concat!(env!("CARGO_MANIFEST_DIR"), "/src/tower_consts.rs"),
            out,
        )
        .unwrap();
    }
}
