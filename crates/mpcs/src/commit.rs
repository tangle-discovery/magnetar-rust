//! mpcs::commit — Ligerito matrix commitment (design §3).
//!
//! chop(T, (mu, nu)) is the row-major split with the COLUMN part on the LOW
//! bits: entry (row, col) = T[row * 2^nu + col]. encode_matrix rs_extends each
//! column (rate 1/4 => rows over D_{mu+2}) in parallel over columns in fixed
//! chunk order (deterministic regardless of thread count); leaves are the
//! 4*2^mu codeword rows serialized 16B LE per element; the commitment is the
//! mhash merkle root.

use mfield::K;
use mhash::{merkle_leaf, merkle_node, merkle_verify};

/// All node levels of the digest tree, bottom-up: levels[0] = leaf digests,
/// levels[i+1][j] = node(levels[i][2j], levels[i][2j+1]); odd levels duplicate
/// their last node. levels.last() = [root]. Levels with many nodes are hashed
/// in parallel over fixed chunks (disjoint writes, deterministic).
fn digest_tree_levels(digests: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
    digest_tree_levels_from(digests.to_vec())
}

/// [scale-memory] owned-input variant: the leaf level is MOVED in as
/// levels[0] (no copy of the leaf digests — 0.25 GiB at mu0=20 — and no
/// re-walk of the tree per `open_rows` call, which previously rebuilt every
/// level from the leaves each time it was opened).
fn digest_tree_levels_from(mut cur: Vec<[u8; 32]>) -> Vec<Vec<[u8; 32]>> {
    assert!(!cur.is_empty(), "merkle tree needs at least one leaf");
    let mut levels = Vec::new();
    while cur.len() > 1 {
        let pairs = (cur.len() + 1) / 2;
        let mut next = vec![[0u8; 32]; pairs];
        {
            let threads = worker_count(pairs);
            let chunk = (pairs + threads - 1) / threads;
            let src = &cur[..];
            std::thread::scope(|scope| {
                let mut handles = Vec::new();
                for (t, slot) in next.chunks_mut(chunk).enumerate() {
                    let base = t * chunk;
                    handles.push(scope.spawn(move || {
                        for (j, out) in slot.iter_mut().enumerate() {
                            let i = base + j;
                            let (l, r) = if 2 * i + 1 < src.len() {
                                (src[2 * i], src[2 * i + 1])
                            } else {
                                (src[2 * i], src[2 * i])
                            };
                            *out = merkle_node(&l, &r);
                        }
                    }));
                }
                for h in handles {
                    h.join().expect("merkle level worker panicked");
                }
            });
        }
        levels.push(std::mem::replace(&mut cur, next));
    }
    levels.push(cur);
    levels
}

/// Root over leaf DIGESTS (leaf i = merkle_leaf(i, row_i)); odd levels
/// duplicate their last node. Matches mhash::merkle_verify's framing for
/// arbitrary-length row values.
fn digest_tree_root(digests: &[[u8; 32]]) -> [u8; 32] {
    let levels = digest_tree_levels(digests);
    levels.last().expect("nonempty")[0]
}

/// Sibling path (bottom-up) for `index` over leaf digests.
fn digest_tree_open(digests: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
    assert!(index < digests.len(), "index out of range");
    let levels = digest_tree_levels(digests);
    let mut path = Vec::with_capacity(levels.len());
    let mut idx = index;
    for level in &levels[..levels.len() - 1] {
        let sib = if idx % 2 == 0 {
            if idx + 1 < level.len() { level[idx + 1] } else { level[idx] }
        } else {
            level[idx - 1]
        };
        path.push(sib);
        idx /= 2;
    }
    path
}
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::rs::rs_extend_rate_into;

/// Crate-visible RSS mark (this run's speed program): MAGNETAR_RSS=1 prints
/// VmRSS/VmHWM at the call site; zero cost when unset. For profiling the
/// batch stage's large-table lifetimes.
pub(crate) fn batch_rmark(label: &str) {
    if std::env::var("MAGNETAR_RSS").is_ok() {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let get = |key: &str| {
            status
                .lines()
                .find(|l| l.starts_with(key))
                .and_then(|l| l.split_whitespace().nth(1).map(|s| s.to_string()))
                .unwrap_or_default()
        };
        eprintln!(
            "[mpcs-rss] {:>28} VmRSS {} KiB VmHWM {} KiB",
            label,
            get("VmRSS:"),
            get("VmHWM:")
        );
    }
}

/// [rate-2e18] env-gated per-round WALL clock for the mosaic batch loop:
/// MAGNETAR_ROUND_TIMING=1 prints `[mpcs-round] bw:rK <secs>` per round
/// (start-marks carry the previous round's elapsed; zero cost when unset).
pub(crate) fn batch_round_t0() -> Option<std::time::Instant> {
    if std::env::var("MAGNETAR_ROUND_TIMING").is_ok() {
        Some(std::time::Instant::now())
    } else {
        None
    }
}

pub(crate) fn batch_round_mark(t0: &Option<std::time::Instant>, label: &str) {
    if let Some(t0) = t0 {
        eprintln!("[mpcs-round] {:>10} {:>9.3} s", label, t0.elapsed().as_secs_f64());
    }
}

/// 0 = auto (MAGNETAR_THREADS env, else available_parallelism capped).
static ENCODE_THREADS: AtomicUsize = AtomicUsize::new(0);

/// Override the encode/hashing thread count (tests set 1 vs N to check
/// determinism). 0 restores automatic selection.
pub fn set_encode_threads(n: usize) {
    ENCODE_THREADS.store(n, Ordering::SeqCst);
}

fn worker_count(items: usize) -> usize {
    let cfg = ENCODE_THREADS.load(Ordering::SeqCst);
    let t = if cfg == 0 { auto_threads() } else { cfg };
    t.min(items).max(1)
}

/// Crate-visible worker count for parallel fills outside this module
/// (e.g. the mosaic h-table fill): same policy as the encode stages.
pub(crate) fn worker_count_pub(items: usize) -> usize {
    worker_count(items)
}

/// Automatic thread count: the cgroup CPU quota (this run's host: 16 CPUs
/// for 24 affinitized logical / 16 physical cores), capped, overridable via
/// MAGNETAR_THREADS for A/B measurement (read once; zero cost when unset).
/// The pre-rc103 cap was 12, tuned on the previous 16-logical-CPU SMT box;
/// this host has 16 PHYSICAL cores under the quota, so the cap is now the
/// quota itself. Determinism is unaffected (fixed chunk order per element,
/// disjoint writes; mosaic.rs pins 1-vs-N byte-identity in tests).
pub(crate) fn auto_threads() -> usize {
    static ENV: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let quota = *ENV.get_or_init(|| {
        std::env::var("MAGNETAR_THREADS")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(0)
    });
    if quota > 0 {
        return quota;
    }
    let cpu = cgroup_cpu_quota()
        .or_else(|| std::thread::available_parallelism().ok().map(|n| n.get()))
        .unwrap_or(1);
    cpu.min(CAP).max(1)
}

/// Hard ceiling on automatic thread count.
const CAP: usize = 16;

/// cgroup v2/v1 CPU quota in whole CPUs (ceil), if readable.
fn cgroup_cpu_quota() -> Option<usize> {
    let clamp = |q: u64, p: u64| -> Option<usize> {
        if q == 0 || p == 0 {
            return None;
        }
        Some(((q + p - 1) / p) as usize)
    };
    if let Ok(s) = std::fs::read_to_string("/sys/fs/cgroup/cpu.max") {
        let mut it = s.split_whitespace();
        let q = it.next()?;
        let p = it.next().unwrap_or("100000");
        if q == "max" {
            return None;
        }
        return clamp(q.parse().ok()?, p.parse().ok()?);
    }
    if let (Ok(q), Ok(p)) = (
        std::fs::read_to_string("/sys/fs/cgroup/cpu/cpu.cfs_quota_us"),
        std::fs::read_to_string("/sys/fs/cgroup/cpu/cpu.cfs_period_us"),
    ) {
        return clamp(q.trim().parse().ok()?, p.trim().parse().ok()?);
    }
    None
}

/// Run `f(start, end)` over fixed chunks covering 0..items, in order, on up to
/// `threads` scoped threads. Output is byte-identical for any thread count
/// because chunks are disjoint and written in fixed positions. Small ranges
/// run inline (thread spawn would dominate).
pub(crate) fn for_each_chunk_parallel<F>(items: usize, f: F)
where
    F: Fn(usize, usize) + Send + Sync,
{
    if items == 0 {
        return;
    }
    if items < 4096 {
        f(0, items);
        return;
    }
    let threads = worker_count(items);
    if threads <= 1 {
        f(0, items);
        return;
    }
    let chunk = (items + threads - 1) / threads;
    let f = &f;
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for t in 0..threads {
            let start = t * chunk;
            let end = ((t + 1) * chunk).min(items);
            if start >= end {
                continue;
            }
            handles.push(scope.spawn(move || f(start, end)));
        }
        for h in handles {
            h.join().expect("encode worker panicked");
        }
    });
}

/// Elementwise parallel fill: f(start, end, &mut buf[start..end]) over fixed
/// chunks; disjoint writes, byte-identical for any thread count.
pub(crate) fn for_each_chunk_mut_parallel<T, F>(buf: &mut [T], f: F)
where
    T: Send + Sync,
    F: Fn(usize, usize, &mut [T]) + Send + Sync,
{
    for_each_chunk_mut_parallel_min(buf, 4096, f);
}

/// `for_each_chunk_mut_parallel` for heavy per-item work (e.g. one
/// `lagrange_row` per query): parallelizes from 2 items up.
pub(crate) fn for_each_chunk_mut_parallel_min<T, F>(buf: &mut [T], min_items: usize, f: F)
where
    T: Send + Sync,
    F: Fn(usize, usize, &mut [T]) + Send + Sync,
{
    let n = buf.len();
    if n == 0 {
        return;
    }
    if n < min_items.max(2) {
        f(0, n, buf);
        return;
    }
    let threads = worker_count(n);
    if threads <= 1 {
        f(0, n, buf);
        return;
    }
    let chunk = (n + threads - 1) / threads;
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for (t, slot) in buf.chunks_mut(chunk).enumerate() {
            let start = t * chunk;
            let end = (start + chunk).min(n);
            let f = &f;
            handles.push(scope.spawn(move || f(start, end, slot)));
        }
        for h in handles {
            h.join().expect("encode worker panicked");
        }
    });
}

/// Ligerito parameters. dims[0] = (mu0, nu0) with mu0 + nu0 = N = log2 table
/// length; mu_{i+1} + nu_{i+1} = mu_i; RS rate 2^{-log_inv_rate} per column
/// at EVERY level (log_inv_rate in 2..=4: rate 1/4, 1/8 or 1/16).
#[derive(Clone, Debug)]
pub struct LigeritoParams {
    pub dims: Vec<(u32, u32)>,
    pub queries: usize,
    pub log_inv_rate: u32,
}

impl LigeritoParams {
    pub fn new(dims: Vec<(u32, u32)>, queries: usize) -> Self {
        LigeritoParams {
            dims,
            queries,
            log_inv_rate: 2,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.dims.is_empty() {
            return Err("dims must be non-empty".into());
        }
        if self.queries == 0 {
            return Err("queries must be positive".into());
        }
        if !(2..=4).contains(&self.log_inv_rate) {
            return Err(format!(
                "log_inv_rate must be in 2..=4 (rate 1/4, 1/8 or 1/16; got {})",
                self.log_inv_rate
            ));
        }
        for i in 1..self.dims.len() {
            if self.dims[i].0 + self.dims[i].1 != self.dims[i - 1].0 {
                return Err(format!(
                    "dims[{i}] must sum to dims[{}].0 (got {}+{} != {})",
                    i - 1, self.dims[i].0, self.dims[i].1, self.dims[i - 1].0
                ));
            }
            if self.dims[i].1 == 0 {
                return Err(format!("dims[{i}].1 (nu) must be positive"));
            }
        }
        Ok(())
    }

    /// Number of recursive levels beyond the top commitment.
    pub fn r_levels(&self) -> usize {
        self.dims.len() - 1
    }
}

/// Chop into the 2^nu column vectors of the (mu, nu) matrix:
/// column c = (T[c], T[2^nu + c], ..., T[(2^mu - 1)*2^nu + c]).
#[allow(non_snake_case)]
pub fn chop(T: &[K], mu: u32, nu: u32) -> Vec<Vec<K>> {
    let n2 = 1usize << nu;
    let rows = 1usize << mu;
    assert_eq!(T.len(), rows * n2, "table length must be 2^(mu+nu)");
    (0..n2)
        .map(|c| (0..rows).map(|r| T[r * n2 + c]).collect())
        .collect()
}

/// Encoded (committed) matrix: codeword storage plus the Merkle tree leaves.
pub struct EncodedMatrix {
    #[allow(dead_code)]
    mu: u32,
    nu: u32,
    /// col-major: cols[c * rows_total + q] = E[c][q]
    cols: Vec<K>,
    rows_total: usize, // = 4 << mu
    leaves: Vec<[u8; 32]>,
    /// [scale-memory] digest-tree node levels ABOVE the leaves, bottom-up;
    /// the last entry is the [root] level. Cached at encode time (the tree
    /// was already fully walked for the root) so `open_rows` walks paths
    /// without rebuilding (and without copying the leaf level).
    upper: Vec<Vec<[u8; 32]>>,
    root: [u8; 32],
}

impl EncodedMatrix {
    pub fn rows_total(&self) -> usize {
        self.rows_total
    }

    pub fn row_width(&self) -> usize {
        1usize << self.nu
    }

    /// Row q: (E[0][q], ..., E[2^nu - 1][q]).
    pub fn row(&self, q: usize) -> Vec<K> {
        assert!(q < self.rows_total);
        (0..(1usize << self.nu))
            .map(|c| self.cols[c * self.rows_total + q])
            .collect()
    }

    /// Serialized row bytes: 16B little-endian per element.
    pub fn row_bytes(&self, q: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.row_width() * 16);
        for c in 0..(1usize << self.nu) {
            out.extend_from_slice(&self.cols[c * self.rows_total + q].canonical_bytes());
        }
        out
    }

    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    /// Merkle leaf hashes (for tests).
    pub fn leaves(&self) -> &[[u8; 32]] {
        &self.leaves
    }

    /// [scale-memory] release the codewords and the digest tree after the
    /// rows/paths of the only query phase that reads them have been
    /// extracted. The root stays (already committed to the transcript).
    /// `is_shed` marks the matrix; a later `open` re-encodes from the table.
    pub fn shed(&mut self) {
        self.cols = Vec::new();
        self.leaves = Vec::new();
        self.upper = Vec::new();
    }

    /// True after [`EncodedMatrix::shed`]: codewords and tree are gone.
    pub fn is_shed(&self) -> bool {
        self.cols.is_empty()
    }

    /// Batched row opening: (row bytes, sibling path) per query index.
    /// [scale-memory] paths walk the CACHED digest-tree levels (leaves +
    /// `upper`): the old path rebuilt the whole tree per call — a full copy
    /// of the leaf digests plus every node level (together ~0.75 GiB at
    /// mu0 = 20, rate 1/8) allocated and dropped per `open_rows` call.
    pub fn open_rows(&self, queries: &[usize]) -> Vec<(Vec<u8>, Vec<[u8; 32]>)> {
        assert!(
            !self.is_shed(),
            "open_rows on a shed matrix: re-encode from the table first"
        );
        let sib_at = |level: &[[u8; 32]], idx: usize| -> [u8; 32] {
            if idx % 2 == 0 {
                if idx + 1 < level.len() { level[idx + 1] } else { level[idx] }
            } else {
                level[idx - 1]
            }
        };
        queries
            .iter()
            .map(|&q| {
                let rb = self.row_bytes(q);
                // Sibling path bottom-up: leaf level first, then every node
                // level above except the [root] level — the same walk the
                // freshly built tree took (odd levels duplicate their last
                // node, handled by the idx+1 < len test on the STORED level).
                let mut path = Vec::with_capacity(self.upper.len());
                if self.upper.is_empty() {
                    return (rb, path); // single-leaf tree: no siblings
                }
                let mut idx = q;
                path.push(sib_at(&self.leaves, idx));
                idx /= 2;
                for level in &self.upper[..self.upper.len() - 1] {
                    path.push(sib_at(level, idx));
                    idx /= 2;
                }
                (rb, path)
            })
            .collect()
    }
}

/// Verify one opened row against a root.
pub fn verify_row(root: &[u8; 32], q: usize, row_bytes: &[u8], path: &[[u8; 32]]) -> bool {
    merkle_verify(root, q, row_bytes, path)
}

/// Encode the (mu, nu) chop of T: rs_extend every column at rate
/// 2^{-log_inv_rate}, parallel over columns in fixed chunk order, then hash
/// all leaves (parallel) and take the mhash merkle root.
#[allow(non_snake_case)]
pub fn encode_matrix(T: &[K], mu: u32, nu: u32, log_inv_rate: u32) -> EncodedMatrix {
    let pt0 = batch_round_t0();
    // [scale-memory] chop() is GONE: it materialized the full column
    // transpose of T (a 2^N K copy — 256 MiB at T=2^18, 1 GiB at 2^20) just
    // so columns could be contiguous. Workers now gather their column by
    // STRIDE out of T into a small reusable buffer: same elements, same
    // order, no copy of the table.
    let n_cols = 1usize << nu;
    let col_len = 1usize << mu;
    debug_assert_eq!(T.len(), n_cols * col_len, "table length must be 2^(mu+nu)");
    let rows_total = (1usize << log_inv_rate) << mu;
    let mut cols = vec![K::ZERO; n_cols * rows_total];
    {
        // Column chunks: each scoped thread owns disjoint output slices.
        // [enc-buffers] Each thread allocates its interp/eval scratch ONCE
        // and extends every column of its chunk in place into `cols`
        // (rs_extend_rate_into): no per-column Vec churn (the pre-wave-2
        // loop allocated ~21n K of zeroed buffers per column — ~22 GiB of
        // page-faulting churn for the (20,6) top chop — plus a full
        // codeword copy). Identical math and write order per column, so
        // byte-identical output for any thread count.
        // [scale-memory] the thread count is additionally capped so the
        // per-thread scratch (12 * column bytes: gather n + interp n +
        // interp scratch 2n + eval scratch 8n) fits ENCODE_BUF_BUDGET
        // (default 1.5 GiB, MAGNETAR_ENCODE_BUF_MB): at paper scale the top
        // columns are 2^22 K (768 MiB/thread) and 16 hoisted threads would
        // alone hold ~12 GiB. Determinism unaffected (disjoint columns in
        // fixed chunk order). Wall tradeoff documented for s4 (perf).
        let per_thread_bytes = 12usize * col_len * 16;
        let budget = encode_buf_budget();
        let threads = worker_count(n_cols)
            .min((budget / per_thread_bytes).max(1))
            .min(n_cols)
            .max(1);
        let chunk_cols = (n_cols + threads - 1) / threads;
        let n_msg = rows_total >> log_inv_rate; // message column length 2^mu
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for (t, slot) in cols.chunks_mut(chunk_cols * rows_total).enumerate() {
                let base = t * chunk_cols;
                handles.push(scope.spawn(move || {
                    let mut interp_buf = vec![K::ZERO; n_msg];
                    let mut interp_scratch = vec![K::ZERO; 2 * n_msg];
                    let mut eval_scratch = vec![K::ZERO; (2 * log_inv_rate as usize + 4) * n_msg];
                    // [scale-memory] stride gather (the old chop() copy):
                    // column c = (T[r * n_cols + c])_{r<2^mu}
                    let mut col = vec![K::ZERO; n_msg];
                    for (i, out) in slot.chunks_mut(rows_total).enumerate() {
                        let c = base + i;
                        if c >= n_cols {
                            break;
                        }
                        for (r, dst) in col.iter_mut().enumerate() {
                            *dst = T[r * n_cols + c];
                        }
                        rs_extend_rate_into(
                            &col,
                            log_inv_rate,
                            out,
                            &mut interp_buf,
                            &mut interp_scratch,
                            &mut eval_scratch,
                        );
                    }
                }));
            }
            for h in handles {
                h.join().expect("column encode worker panicked");
            }
        });
    }
    batch_round_mark(&pt0, "enc:rs_extend");
    let mut leaves = vec![[0u8; 32]; rows_total];
    {
        let threads = worker_count(rows_total);
        let chunk_rows = (rows_total + threads - 1) / threads;
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for (t, slot) in leaves.chunks_mut(chunk_rows).enumerate() {
                let base = t * chunk_rows;
                let cols = &cols;
                handles.push(scope.spawn(move || {
                    let mut buf = Vec::with_capacity(n_cols * 16);
                    for (i, leaf) in slot.iter_mut().enumerate() {
                        let q = base + i;
                        buf.clear();
                        for c in 0..n_cols {
                            buf.extend_from_slice(&cols[c * rows_total + q].canonical_bytes());
                        }
                        *leaf = merkle_leaf(q as u64, &buf);
                    }
                }));
            }
            for h in handles {
                h.join().expect("leaf hashing worker panicked");
            }
        });
    }
    batch_round_mark(&pt0, "enc:leaves");
    // [scale-memory] the tree walk keeps its levels: leaves (moved out of
    // `levels[0]`, no copy) + the node levels above (last = [root]). The
    // root is levels.last()[0] exactly as before; open_rows walks the cached
    // levels instead of rebuilding the tree per call.
    let mut levels = digest_tree_levels_from(leaves);
    let root = levels.last().expect("nonempty")[0];
    let leaves = levels.remove(0);
    let upper = levels;
    batch_round_mark(&pt0, "enc:root");
    EncodedMatrix {
        mu,
        nu,
        cols,
        rows_total,
        leaves,
        upper,
        root,
    }
}

/// Scratch budget for the encode workers (bytes). Default 1536 MiB;
/// MAGNETAR_ENCODE_BUF_MB overrides (measured A/B knob).
fn encode_buf_budget() -> usize {
    static BUDGET: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *BUDGET.get_or_init(|| {
        std::env::var("MAGNETAR_ENCODE_BUF_MB")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(1536)
            * (1 << 20)
    })
}

/// Top-level commitment: encode T at dims[0] and return (root, matrix).
#[allow(non_snake_case)]
pub fn commit(T: &[K], params: &LigeritoParams) -> ([u8; 32], EncodedMatrix) {
    params.validate().expect("invalid LigeritoParams");
    let (mu0, nu0) = params.dims[0];
    assert_eq!(T.len(), 1usize << (mu0 + nu0), "table length mismatch");
    let m = encode_matrix(T, mu0, nu0, params.log_inv_rate);
    (m.root(), m)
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

    fn rand_k(s: &mut u64) -> K {
        K(((splitmix(s) as u128) << 64) | splitmix(s) as u128)
    }

    #[test]
    fn chop_layout() {
        // entry (row, col) = T[row * 2^nu + col]
        let mut s = 1u64;
        let (mu, nu) = (3u32, 2u32);
        let T: Vec<K> = (0..(1 << (mu + nu))).map(|_| rand_k(&mut s)).collect();
        let cols = chop(&T, mu, nu);
        assert_eq!(cols.len(), 1 << nu);
        for c in 0..(1usize << nu) {
            assert_eq!(cols[c].len(), 1 << mu);
            for r in 0..(1usize << mu) {
                assert_eq!(cols[c][r], T[r * (1 << nu) + c]);
            }
        }
    }

    #[test]
    fn encode_rows_are_rs_codewords() {
use crate::rs::{rs_extend_rate, rs_extend_rate_into};
        let mut s = 2u64;
        let (mu, nu) = (3u32, 2u32);
        let T: Vec<K> = (0..(1 << (mu + nu))).map(|_| rand_k(&mut s)).collect();
        let m = encode_matrix(&T, mu, nu, 2);
        for c in 0..(1usize << nu) {
            let col: Vec<K> = (0..(1usize << mu)).map(|r| T[r * (1 << nu) + c]).collect();
            let ext = rs_extend_rate(&col, 2);
            for q in 0..(4usize << mu) {
                assert_eq!(m.row(q)[c], ext[q]);
            }
        }
        // row bytes are 16B LE per element
        let rb = m.row_bytes(5);
        assert_eq!(rb.len(), (1usize << nu) * 16);
        assert_eq!(rb[..16], m.row(5)[0].canonical_bytes());
    }

    #[test]
    fn commit_deterministic_same_input() {
        let mut s = 3u64;
        let (mu, nu) = (4u32, 3u32);
        let T: Vec<K> = (0..(1 << (mu + nu))).map(|_| rand_k(&mut s)).collect();
        let (r1, _) = commit(&T, &LigeritoParams::new(vec![(mu, nu)], 4));
        let (r2, _) = commit(&T, &LigeritoParams::new(vec![(mu, nu)], 4));
        assert_eq!(r1, r2);
    }

    #[test]
    fn commit_deterministic_across_thread_counts() {
        let mut s = 4u64;
        let (mu, nu) = (4u32, 4u32);
        let T: Vec<K> = (0..(1 << (mu + nu))).map(|_| rand_k(&mut s)).collect();
        set_encode_threads(1);
        let (r1, m1) = commit(&T, &LigeritoParams::new(vec![(mu, nu)], 4));
        set_encode_threads(3);
        let (r3, m3) = commit(&T, &LigeritoParams::new(vec![(mu, nu)], 4));
        set_encode_threads(8);
        let (r8, m8) = commit(&T, &LigeritoParams::new(vec![(mu, nu)], 4));
        set_encode_threads(0);
        assert_eq!(r1, r3);
        assert_eq!(r1, r8);
        assert_eq!(m1.row_bytes(7), m3.row_bytes(7));
        assert_eq!(m1.row_bytes(7), m8.row_bytes(7));
        for q in [0usize, 1, 17, 63] {
            assert_eq!(m1.row_bytes(q), m8.row_bytes(q));
        }
    }

    #[test]
    fn row_opening_and_verification() {
        let mut s = 5u64;
        let (mu, nu) = (3u32, 3u32);
        let T: Vec<K> = (0..(1 << (mu + nu))).map(|_| rand_k(&mut s)).collect();
        let (root, m) = commit(&T, &LigeritoParams::new(vec![(mu, nu)], 4));
        let queries = [0usize, 5, 17, 31];
        let opened = m.open_rows(&queries);
        for (t, &q) in queries.iter().enumerate() {
            assert!(verify_row(&root, q, &opened[t].0, &opened[t].1));
            // tampered row fails
            let mut bad = opened[t].0.clone();
            bad[3] ^= 0x40;
            assert!(!verify_row(&root, q, &bad, &opened[t].1));
            // wrong index fails
            assert!(!verify_row(&root, q ^ 1, &opened[t].0, &opened[t].1));
            // tampered path fails
            if !opened[t].1.is_empty() {
                let mut p = opened[t].1.clone();
                p[0][0] ^= 1;
                assert!(!verify_row(&root, q, &opened[t].0, &p));
            }
        }
    }

    #[test]
    fn params_validation() {
        assert!(LigeritoParams::new(vec![(4, 3), (2, 2)], 4).validate().is_ok());
        assert!(LigeritoParams::new(vec![(4, 3), (3, 2)], 4).validate().is_err());
        assert!(LigeritoParams::new(vec![], 4).validate().is_err());
        assert!(LigeritoParams::new(vec![(4, 3)], 0).validate().is_err());
        let mut p = LigeritoParams::new(vec![(4, 3)], 4);
        p.log_inv_rate = 3;
        assert!(p.validate().is_ok());
        p.log_inv_rate = 5;
        assert!(p.validate().is_err());
        p.log_inv_rate = 1;
        assert!(p.validate().is_err());
    }
}
