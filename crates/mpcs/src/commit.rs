//! mpcs::commit — Ligerito matrix commitment (design §3).
//!
//! chop(T, (mu, nu)) is the row-major split with the COLUMN part on the LOW
//! bits: entry (row, col) = T[row * 2^nu + col]. encode_matrix rs_extends each
//! column (rate 1/4 => rows over D_{mu+2}) in parallel over columns in fixed
//! chunk order (deterministic regardless of thread count); leaves are the
//! 4*2^mu codeword rows serialized 16B LE per element; the commitment is the
//! mhash merkle root.

use mfield::K;
use mhash::{merkle_leaf, merkle_node, merkle_verify, LeafMidstate};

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
            if idx + 1 < level.len() {
                level[idx + 1]
            } else {
                level[idx]
            }
        } else {
            level[idx - 1]
        };
        path.push(sib);
        idx /= 2;
    }
    path
}
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::rs::{self, rs_extend_rate_into};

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
        eprintln!(
            "[mpcs-round] {:>10} {:>9.3} s",
            label,
            t0.elapsed().as_secs_f64()
        );
    }
}

/// 0 = auto (MAGNETAR_THREADS env, else available_parallelism capped).
static ENCODE_THREADS: AtomicUsize = AtomicUsize::new(0);

/// Override the encode/hashing thread count (tests set 1 vs N to check
/// determinism). 0 restores automatic selection.
pub fn set_encode_threads(n: usize) {
    ENCODE_THREADS.store(n, Ordering::SeqCst);
}

/// [test-infra] ENCODE_THREADS is process-global and the default harness
/// runs tests concurrently: tests that configure it (or assert on worker
/// counts derived from it, e.g. rs's eval_subspace parallel-branch pin)
/// must hold this lock so a neighboring test's override cannot leak in.
#[cfg(test)]
pub(crate) static ENCODE_THREADS_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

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
                    i - 1,
                    self.dims[i].0,
                    self.dims[i].1,
                    self.dims[i - 1].0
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
    /// log_inv_rate the matrix was encoded at (row extraction re-extends).
    lir: u32,
    /// col-major: cols[c * rows_total + q] = E[c][q]. EMPTY for a virtual
    /// (streaming-encoded) matrix — rows re-extend from the table on demand.
    cols: Vec<K>,
    rows_total: usize, // = 4 << mu
    leaves: Vec<[u8; 32]>,
    /// [scale-memory] digest-tree node levels ABOVE the leaves, bottom-up;
    /// the last entry is the [root] level. Cached at encode time (the tree
    /// was already fully walked for the root) so `open_rows` walks paths
    /// without rebuilding (and without copying the leaf level).
    upper: Vec<Vec<[u8; 32]>>,
    root: [u8; 32],
    /// [scale-memory] codewords were never materialized (streaming encode
    /// for shapes whose codeword exceeds the budget): row extraction
    /// re-extends columns from the committed table.
    streamed: bool,
    /// [scale-memory] codewords and tree released after the query rows and
    /// paths were extracted (`shed`); a re-open re-encodes from the table.
    shed: bool,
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
        self.shed = true;
    }

    /// True after [`EncodedMatrix::shed`]: codewords and tree are gone.
    pub fn is_shed(&self) -> bool {
        self.shed
    }

    /// True for a streaming-encoded matrix: codewords were never held and
    /// row extraction re-extends from the source table passed to
    /// `open_rows` (callers must retain that table — for deeper Ligerito
    /// levels it is the level's split table, not the committed root table).
    pub fn is_streamed(&self) -> bool {
        self.streamed
    }

    /// Batched row opening: (row, sibling path) per query index. The row is
    /// returned as K values (serialize with `canonical_bytes` per element,
    /// column-ascending — byte-identical to the old `row_bytes`).
    /// [scale-memory] paths walk the CACHED digest-tree levels (leaves +
    /// `upper`): the old path rebuilt the whole tree per call — a full copy
    /// of the leaf digests plus every node level (together ~0.75 GiB at
    /// mu0 = 20, rate 1/8) allocated and dropped per `open_rows` call.
    /// [scale-memory] `T` is the committed table: a VIRTUAL (streamed)
    /// matrix holds no codewords — its rows re-extend the queried columns
    /// of T once (one pass, budget-capped threads), identical values to the
    /// materialized codeword by construction.
    pub fn open_rows(&self, queries: &[usize], T: &[K]) -> Vec<(Vec<K>, Vec<[u8; 32]>)> {
        assert!(
            !self.is_shed(),
            "open_rows on a shed matrix: re-encode from the table first"
        );
        let sib_at = |level: &[[u8; 32]], idx: usize| -> [u8; 32] {
            if idx % 2 == 0 {
                if idx + 1 < level.len() {
                    level[idx + 1]
                } else {
                    level[idx]
                }
            } else {
                level[idx - 1]
            }
        };
        let rows: Vec<Vec<K>> = if self.streamed {
            self.virtual_rows(T, queries)
        } else {
            // Materialized: the codewords are resident; T is not consulted
            // (deeper levels are encoded from their own split tables).
            queries.iter().map(|&q| self.row(q)).collect()
        };
        queries
            .iter()
            .zip(rows.into_iter())
            .map(|(&q, row)| {
                // Sibling path bottom-up: leaf level first, then every node
                // level above except the [root] level — the same walk the
                // freshly built tree took (odd levels duplicate their last
                // node, handled by the idx+1 < len test on the STORED level).
                let mut path = Vec::with_capacity(self.upper.len());
                if self.upper.is_empty() {
                    return (row, path); // single-leaf tree: no siblings
                }
                let mut idx = q;
                path.push(sib_at(&self.leaves, idx));
                idx /= 2;
                for level in &self.upper[..self.upper.len() - 1] {
                    path.push(sib_at(level, idx));
                    idx /= 2;
                }
                (row, path)
            })
            .collect()
    }

    /// [scale-memory] rows of a virtual matrix: ONE re-extend pass over the
    /// columns of the committed table (stride gather + rs_extend into a
    /// per-thread codeword buffer, budget-capped thread count), scattering
    /// the queried positions into row-major rows. Deterministic: the
    /// extension is a pure function of the column, so every recomputed
    /// value equals the materialized codeword entry bit for bit.
    fn virtual_rows(&self, T: &[K], queries: &[usize]) -> Vec<Vec<K>> {
        let n_cols = 1usize << self.nu;
        let col_len = 1usize << self.mu;
        let lir = self.lir;
        assert_eq!(T.len(), n_cols * col_len, "table length must be 2^(mu+nu)");
        assert!(
            !queries.is_empty() && queries.iter().all(|&q| q < self.rows_total),
            "query out of range"
        );
        let mut out = vec![vec![K::ZERO; n_cols]; queries.len()];
        let rows_total = self.rows_total;
        // [scale-memory wall] outer x inner split, same policy as the
        // streaming encode's wave: outer column threads, each extending
        // with parallel-leaf eval threads; (outer x inner) under the thread
        // budget and the whole set under the wave memory budget.
        // [DIET#10] honest per-thread footprint (was rows_total + 3n):
        // codeword rows_total + col 1n + interp 1n + interp-scratch 2n +
        // eval-scratch (2*lir+4)n = rows_total + (8 + 2*lir)*n K.
        // [rs-blocked] 8-column groups: one interleaved codeword
        // (8*rows_total) + gather/interp buffers (32n) + per inner leaf
        // thread 48n (allocated inside rs_extend8_blocked); per-column
        // values are byte-identical to the per-column path.
        let blk = crate::rs_blocked::blocked_active() && n_cols % crate::rs_blocked::B == 0;
        let group = if blk { crate::rs_blocked::B } else { 1 };
        let per_col_k = rows_total + (8 + 2 * lir as usize) * col_len;
        let per_leaf_thread_k = 6 * col_len;
        let t = auto_threads();
        let budget_k = enc_wave_budget() / 16;
        let mut outer = 4usize;
        let mut inner = 1usize;
        'outer: for &w_try in [32usize, 16, 8, 4].iter() {
            let w = w_try.min(n_cols);
            if w > n_cols / group {
                continue; // blocked workers need 8-divisible column ranges
            }
            let i_try = (t / w).max(1).min(8);
            for &i in [i_try, (i_try / 2).max(1), 1usize].iter() {
                let mem_k = if blk {
                    // per WORKER: interleaved group codeword + gather/interp
                    // buffers + per inner leaf thread (allocated inside
                    // rs_extend8_blocked).
                    w * ((group * rows_total) + (5 * group) * col_len)
                        + w * i * (6 * group) * col_len
                } else {
                    w * per_col_k + w * i * per_leaf_thread_k
                };
                if mem_k <= budget_k {
                    outer = w;
                    inner = i;
                    break 'outer;
                }
            }
        }
        // Threads own COLUMN ranges (each re-extends its columns once) and
        // report (row t, column c, value) findings; the scatter into the
        // row-major rows is sequential over disjoint positions. Blocked
        // mode keeps the ranges 8-divisible so every range runs as groups.
        let mut threads = outer.min(n_cols).max(1);
        if blk {
            threads = threads.min(n_cols / group);
        }
        let chunk_cols = n_cols.div_ceil(threads);
        // Threads own COLUMN ranges (each re-extends its columns once) and
        // report (row t, column c, value) findings; the scatter into the
        // row-major rows is sequential over disjoint positions.
        let mut found: Vec<Vec<(usize, usize, K)>> = vec![Vec::new(); threads];
        {
            let found_slice = &mut found[..];
            std::thread::scope(|scope| {
                let mut handles = Vec::new();
                for (t, slot) in found_slice.iter_mut().enumerate() {
                    let c0 = t * chunk_cols;
                    let c1 = ((t + 1) * chunk_cols).min(n_cols);
                    let blk = blk;
                    handles.push(scope.spawn(move || {
                        if blk {
                            // 8-column blocked groups over the range; each
                            // group's interleaved codeword answers the same
                            // query positions (cw[q] of column c is
                            // cw_blk[q * 8 + c]).
                            let mut vals = vec![K::ZERO; group * col_len];
                            let mut cw_blk = vec![K::ZERO; group * rows_total];
                            let mut io = vec![K::ZERO; group * col_len];
                            let mut isc = vec![K::ZERO; 2 * group * col_len];
                            for gc in (c0..c1).step_by(group) {
                                for r in 0..col_len {
                                    vals[r * group..(r + 1) * group].copy_from_slice(
                                        &T[r * n_cols + gc..r * n_cols + gc + group],
                                    );
                                }
                                crate::rs_blocked::rs_extend8_blocked(
                                    &vals,
                                    lir,
                                    &mut cw_blk,
                                    &mut io,
                                    &mut isc,
                                    inner,
                                );
                                for c in 0..group {
                                    for (tq, &q) in queries.iter().enumerate() {
                                        slot.push((tq, gc + c, cw_blk[q * group + c]));
                                    }
                                }
                            }
                            return;
                        }
                        let mut interp_buf = vec![K::ZERO; col_len];
                        let mut interp_scratch = vec![K::ZERO; 2 * col_len];
                        let mut eval_scratch = vec![K::ZERO; (2 * lir as usize + 4) * col_len];
                        let mut col = vec![K::ZERO; col_len];
                        let mut cw = vec![K::ZERO; rows_total];
                        for c in c0..c1 {
                            for (r, dst) in col.iter_mut().enumerate() {
                                *dst = T[r * n_cols + c];
                            }
                            crate::rs::rs_extend_rate_into_par(
                                &col,
                                lir,
                                &mut cw,
                                &mut interp_buf,
                                &mut interp_scratch,
                                &mut eval_scratch,
                                inner,
                            );
                            for (tq, &q) in queries.iter().enumerate() {
                                slot.push((tq, c, cw[q]));
                            }
                        }
                    }));
                }
                for h in handles {
                    h.join().expect("virtual row worker panicked");
                }
            });
        }
        for slot in found {
            for (t, c, v) in slot {
                out[t][c] = v;
            }
        }
        out
    }
}

/// Verify one opened row against a root.
pub fn verify_row(root: &[u8; 32], q: usize, row_bytes: &[u8], path: &[[u8; 32]]) -> bool {
    merkle_verify(root, q, row_bytes, path)
}

/// Encode the (mu, nu) chop of T: rs_extend every column at rate
/// 2^{-log_inv_rate}, parallel over columns in fixed chunk order, then hash
/// all leaves (parallel) and take the mhash merkle root.
/// [scale-memory] shapes whose codeword matrix exceeds the streaming
/// threshold (default 6 GiB, MAGNETAR_STREAM_COLS_MB; the fib-2^20 Ligerito
/// top is 16 GiB at dims (21,6), rate 1/8 — the whole cgroup) encode
/// STREAMING via [`encode_matrix_streaming`]: identical leaves/root/rows,
/// no codeword materialized.
#[allow(non_snake_case)]
pub fn encode_matrix(T: &[K], mu: u32, nu: u32, log_inv_rate: u32) -> EncodedMatrix {
    let n_cols = 1usize << nu;
    let rows_total = (1usize << log_inv_rate) << mu;
    if n_cols * rows_total * 16 > stream_cols_max() {
        return encode_matrix_streaming(T, mu, nu, log_inv_rate);
    }
    encode_matrix_materialized(T, mu, nu, log_inv_rate)
}

/// Streaming-encode threshold: codeword byte sizes above this take the
/// column-streamed virtual-matrix path. Default 6 GiB; the knob
/// MAGNETAR_STREAM_COLS_MB overrides (tests force it low to exercise the
/// path at small shapes). The override is THREAD-LOCAL: the dispatch runs
/// on the caller's thread, so tests forcing the streaming path cannot
/// perturb concurrent tests' dispatch.
thread_local! {
    static STREAM_COLS_MAX_OVERRIDE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn stream_cols_max() -> usize {
    static DEFAULT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let o = STREAM_COLS_MAX_OVERRIDE.with(|c| c.get());
    if o != 0 {
        return o;
    }
    *DEFAULT.get_or_init(|| {
        std::env::var("MAGNETAR_STREAM_COLS_MB")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(1536)
            * (1 << 20)
    })
}

/// Test hook (thread-local): force the streaming path below `bytes` of
/// codeword (`0` restores the default env threshold; `usize::MAX` forces
/// materialization).
pub fn set_stream_cols_max_bytes(bytes: usize) {
    STREAM_COLS_MAX_OVERRIDE.with(|c| c.set(bytes));
}

/// [scale-memory] streaming top-matrix encode: the codeword matrix
/// (n_cols * rows_total * 16 B) is NEVER allocated. Columns are RS-extended
/// four at a time into a bounded 4-column carousel (parallel, budget-capped
/// threads) and absorbed into compact per-leaf SHA-256 midstates
/// (`mhash::LeafMidstate`, 44 B/leaf — leaf = SHA256(0x00||q_be64||row),
/// the same digest as `merkle_leaf` over the materialized row). Leaf
/// digests, cached tree levels and the root are IDENTICAL to the
/// materialized encode (pinned by test); rows re-extend on demand
/// (`virtual_rows`).
fn encode_matrix_streaming(T: &[K], mu: u32, nu: u32, log_inv_rate: u32) -> EncodedMatrix {
    let pt0 = batch_round_t0();
    let n_cols = 1usize << nu;
    let col_len = 1usize << mu;
    let rows_total = (1usize << log_inv_rate) << mu;
    assert_eq!(T.len(), n_cols * col_len, "table length must be 2^(mu+nu)");
    assert!(
        n_cols % 4 == 0,
        "streaming encode needs 4-divisible column counts"
    );
    let n_groups = n_cols / 4;
    batch_rmark(&format!("enc:m{mu}n{nu}:stream-enter"));
    // Per-leaf midstates, parallel-init with each leaf's index prefix.
    let mut mid: Vec<LeafMidstate> = vec![LeafMidstate::new(0); rows_total];
    for_each_chunk_mut_parallel(&mut mid, |start, end, slot| {
        for (q, m) in (start..end).zip(slot.iter_mut()) {
            *m = LeafMidstate::new(q as u64);
        }
    });
    // [scale-memory] WAVE of `wave` columns: one codeword buffer + one
    // scratch set per extender (the 4-column carousel capped parallelism at
    // 4 — at fib 2^20 that alone was 4x the encode wall). The wave width is
    // a MEMORY budget over (rows_total + 14n) per column (MAGNETAR_ENC_WAVE_MB,
    // default 3072 MiB), multiple of 4, at least 4, at most n_cols. The leaf
    // absorption still runs per 4-column group IN COLUMN ORDER, so the
    // per-leaf byte stream (and hence every digest/root/row) is identical
    // to the 4-column carousel for any wave width.
    // [scale-memory wall] outer x inner thread split: `wave` columns in
    // flight (outer), each extending with `inner` parallel-leaf eval threads
    // (rs_extend_rate_into_par), wave*inner <= the crate thread budget and
    // the whole wave (codewords + scratch + per-leaf buffers) under
    // MAGNETAR_ENC_WAVE_MB. The 4-column-outer sequential-eval wave was
    // ~7x slower per column than the parallel-leaf eval (the wave-2 buffer
    // diet had dropped eval_subspace's parallelism).
    // [DIET#10] honest per-extender footprint: carousel rows_total K
    // (codeword) + the scratch tuple (col 1n + interp 1n + interp-scratch
    // 2n + eval-scratch (2*lir+4)n) = rows_total + (8 + 2*lir)*n K. The
    // old model counted rows_total + 3n and missed the scratch tuple
    // entirely, so the budget check over-admitted columns.
    let per_col_k = rows_total + (8 + 2 * log_inv_rate as usize) * col_len;
    let per_leaf_thread_k = 6 * col_len; // poly + shift tmp + eval scratch
    let t = auto_threads();
    // [rs-blocked] 8-column BLOCKED extenders: every per-level tower
    // constant is shared across the group's columns, so the butterflies
    // run as ymm VPCLMULQDQ two-column products with zero scalar extracts
    // on hosts that have avx2+vpclmulqdq (runtime-detected; scalar-blocked
    // rows elsewhere). Byte-identical per column to the per-column path
    // (rs_blocked::blocked8_matches_scalar); the absorb byte stream is
    // unchanged because a blocked codeword row IS the 8 columns in column
    // order. MAGNETAR_RS_BLOCKED=0 restores the original path.
    let blk = crate::rs_blocked::blocked_active() && n_cols % crate::rs_blocked::B == 0;
    let group = if blk { crate::rs_blocked::B } else { 1 };
    // [DIET#10] the digest tree materializes AFTER the waves (leaves +
    // upper levels ~64 B per row = 4 K-units/row); reserve it before the
    // wave budget spends the same bytes.
    let tree_k = 4 * rows_total;
    let wave_budget_k = (enc_wave_budget() / 16).saturating_sub(tree_k);
    // preference (measured at e18: 16x1 = 70.6s vs 4x4 = 113.8s commit —
    // outer column threads scale better than inner leaf threads): LARGEST
    // wave with the richest inner that fits the memory budget; inner falls
    // only when the wave must shrink. Blocked groups shrink the OUTER
    // thread count by 8x at the same wave width (one extender per group),
    // so wave*inner/8 <= t now matches the thread budget without the
    // scalar path's oversubscription.
    // [DIET#10] wave widths are POWERS OF TWO only: n_waves = n_cols/wave
    // must divide exactly (a non-divisor wave would silently skip the tail
    // columns) and the absorb groups by 4; every real n_cols is a power of
    // two >= 4, so power-of-two waves are always exact divisors.
    let (mut wave, mut inner) = (4usize, 1usize);
    'outer: for &w_try in [32usize, 16, 8, 4].iter() {
        let w = w_try.min(n_cols);
        if w % group != 0 {
            continue; // blocked groups need wave divisible by 8
        }
        debug_assert!(n_cols % w == 0, "wave must divide n_cols exactly");
        let extenders = w / group;
        let i_try = (t / extenders).max(1).min(8);
        for &i in [i_try, (i_try / 2).max(1), 1usize].iter() {
            let mem_k = if blk {
                // per group: interleaved codeword 8*rows_total + gather 8n
                // + interp-out 8n + interp-scratch 16n; per inner leaf
                // thread: poly 8n + shift tmp 8n + descent scratch 32n.
                extenders * ((group * rows_total) + (5 * group) * col_len)
                    + extenders * i * (6 * group) * col_len
            } else {
                w * per_col_k + w * i * per_leaf_thread_k
            };
            if mem_k <= wave_budget_k {
                wave = w;
                inner = i;
                break 'outer;
            }
        }
    }
    let wave = wave.min(n_cols);
    let inner = inner.max(1);
    // FINAL blocked decision: a forced-small wave (budget, tiny n_cols)
    // may not be 8-divisible — the per-column path takes those, so any
    // wave width the budget can produce stays valid.
    let blk = blk && wave % crate::rs_blocked::B == 0;
    let group = if blk { crate::rs_blocked::B } else { 1 };
    if std::env::var("MAGNETAR_TIMING").is_ok() {
        eprintln!(
            "[mpcs-timing] {:>24} wave={wave}x{inner}{} of {n_cols} cols ({})",
            "enc:wave-geom",
            if blk { " blocked8" } else { "" },
            if blk { "8-col groups" } else { "per-column" },
        );
    }
    // Codeword storage: per-column carousel (scalar) or per-group
    // interleaved codeword blocks (blocked — same total bytes).
    let mut carousel: Vec<Vec<K>> = if blk {
        (0..wave / group)
            .map(|_| vec![K::ZERO; group * rows_total])
            .collect()
    } else {
        (0..wave).map(|_| vec![K::ZERO; rows_total]).collect()
    };
    // Extender scratch: scalar keeps the per-column tuple; blocked keeps
    // the group's interleaved gather + interp buffers (leaf buffers are
    // allocated inside rs_extend8_blocked per inner thread).
    let mut scratch: Vec<(Vec<K>, Vec<K>, Vec<K>, Vec<K>)> = if blk {
        (0..wave / group)
            .map(|_| {
                (
                    vec![K::ZERO; group * col_len],
                    vec![K::ZERO; group * col_len],
                    vec![K::ZERO; 2 * group * col_len],
                    Vec::new(),
                )
            })
            .collect()
    } else {
        (0..wave)
            .map(|_| {
                (
                    vec![K::ZERO; col_len],
                    vec![K::ZERO; col_len],
                    vec![K::ZERO; 2 * col_len],
                    vec![K::ZERO; (2 * log_inv_rate as usize + 4) * col_len],
                )
            })
            .collect()
    };
    let n_waves = n_cols / wave;
    let mut ext_us: u64 = 0;
    let mut abs_us: u64 = 0;
    for wv in 0..n_waves {
        // Extend the wave's `wave` columns: one extender per column
        // (scalar) or one extender per 8-column group (blocked).
        let t_ext = std::time::Instant::now();
        {
            let car = &mut carousel;
            let scr = &mut scratch;
            std::thread::scope(|scope| {
                if blk {
                    for (gi, (cv, sv)) in car.iter_mut().zip(scr.iter_mut()).enumerate() {
                        let c0 = wv * wave + gi * group;
                        scope.spawn(move || {
                            // Gather the group's columns interleaved
                            // (element-major): row r's 8 columns are 128
                            // CONTIGUOUS bytes of T.
                            let (vals, ib, is, _) = (&mut sv.0, &mut sv.1, &mut sv.2, &mut sv.3);
                            for r in 0..col_len {
                                vals[r * group..(r + 1) * group]
                                    .copy_from_slice(&T[r * n_cols + c0..r * n_cols + c0 + group]);
                            }
                            crate::rs_blocked::rs_extend8_blocked(
                                vals,
                                log_inv_rate,
                                &mut cv[..],
                                ib,
                                is,
                                inner,
                            );
                        });
                    }
                } else {
                    for (off, (cv, sv)) in car.iter_mut().zip(scr.iter_mut()).enumerate() {
                        let c = wv * wave + off;
                        scope.spawn(move || {
                            let out = &mut cv[..];
                            let (col, ib, is, es) = (&mut sv.0, &mut sv.1, &mut sv.2, &mut sv.3);
                            for (r, dst) in col.iter_mut().enumerate() {
                                *dst = T[r * n_cols + c];
                            }
                            rs::rs_extend_rate_into_par(col, log_inv_rate, out, ib, is, es, inner);
                        });
                    }
                }
            });
        }
        // Absorb the group into every leaf's midstate (parallel over leaf
        // ranges; disjoint state, identical digests for any thread count).
        ext_us = ext_us.saturating_add(t_ext.elapsed().as_micros() as u64);
        let t_abs = std::time::Instant::now();
        // Absorb the wave in 4-column groups, in column order — the SAME
        // per-leaf byte stream as the 4-column carousel (leaf digest =
        // SHA over the row's columns in order), whatever the wave width.
        // In blocked mode a group codeword row IS the 8 columns in order,
        // so each 64-byte absorb group is one contiguous slice of it.
        for g4 in 0..(wave / 4) {
            if blk {
                let gi = g4 / (group / 4);
                let half = (g4 % (group / 4)) * 4; // column offset in the row
                let cw_blk = &carousel[gi];
                for_each_chunk_mut_parallel(&mut mid, |start, end, slot| {
                    let mut gbytes = [0u8; 64];
                    for (q, m) in (start..end).zip(slot.iter_mut()) {
                        let row = &cw_blk[q * group + half..q * group + half + 4];
                        gbytes[0..16].copy_from_slice(&row[0].canonical_bytes());
                        gbytes[16..32].copy_from_slice(&row[1].canonical_bytes());
                        gbytes[32..48].copy_from_slice(&row[2].canonical_bytes());
                        gbytes[48..64].copy_from_slice(&row[3].canonical_bytes());
                        m.absorb_group(&gbytes);
                    }
                });
            } else {
                let a = &carousel[4 * g4];
                let b = &carousel[4 * g4 + 1];
                let cc = &carousel[4 * g4 + 2];
                let d = &carousel[4 * g4 + 3];
                for_each_chunk_mut_parallel(&mut mid, |start, end, slot| {
                    let mut group = [0u8; 64];
                    for (q, m) in (start..end).zip(slot.iter_mut()) {
                        group[0..16].copy_from_slice(&a[q].canonical_bytes());
                        group[16..32].copy_from_slice(&b[q].canonical_bytes());
                        group[32..48].copy_from_slice(&cc[q].canonical_bytes());
                        group[48..64].copy_from_slice(&d[q].canonical_bytes());
                        m.absorb_group(&group);
                    }
                });
            }
        }
        abs_us = abs_us.saturating_add(t_abs.elapsed().as_micros() as u64);
        batch_round_mark(&pt0, &format!("enc:stream-w{wv}"));
    }
    drop(carousel);
    drop(scratch);
    // [scale-memory] wall attribution: extend vs absorb split of the
    // streaming encode (MAGNETAR_TIMING prints it; the RSS marks stay
    // env-gated as before)
    if std::env::var("MAGNETAR_TIMING").is_ok() {
        eprintln!(
            "[mpcs-timing] {:>24} {:>9.3} s (groups={n_groups} extend={ext_us}us absorb={abs_us}us)",
            "enc:stream-split",
            (ext_us + abs_us) as f64 / 1e6,
            ext_us = ext_us,
            abs_us = abs_us
        );
    }
    // Finalize the leaf digests (parallel over leaf ranges).
    let mut leaves = vec![[0u8; 32]; rows_total];
    for_each_chunk_mut_parallel(&mut leaves, |start, end, slot| {
        for (q, l) in (start..end).zip(slot.iter_mut()) {
            *l = mid[q].finish(n_groups);
        }
    });
    drop(mid);
    batch_rmark(&format!("enc:m{mu}n{nu}:stream-leaves"));
    let mut levels = digest_tree_levels_from(leaves);
    let root = levels.last().expect("nonempty")[0];
    let leaves = levels.remove(0);
    let upper = levels;
    batch_round_mark(&pt0, "enc:root");
    EncodedMatrix {
        mu,
        nu,
        lir: log_inv_rate,
        cols: Vec::new(),
        rows_total,
        leaves,
        upper,
        root,
        streamed: true,
        shed: false,
    }
}

#[allow(non_snake_case)]
fn encode_matrix_materialized(T: &[K], mu: u32, nu: u32, log_inv_rate: u32) -> EncodedMatrix {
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
    batch_rmark(&format!("enc:m{mu}n{nu}:cols-alloc"));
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
    batch_rmark(&format!("enc:m{mu}n{nu}:rs-extend"));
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
        lir: log_inv_rate,
        cols,
        rows_total,
        leaves,
        upper,
        root,
        streamed: false,
        shed: false,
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

thread_local! {
    static WAVE_BUDGET_OVERRIDE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Test hook (thread-local): force the streaming-encode wave budget to
/// `bytes` (`0` restores the default adaptive/env policy).
pub fn set_wave_budget_bytes(bytes: usize) {
    WAVE_BUDGET_OVERRIDE.with(|c| c.set(bytes));
}

/// [scale-memory] memory budget for the streaming encode's column wave
/// (bytes, per-column codeword + scratch). MAGNETAR_ENC_WAVE_MB overrides
/// (measured A/B knob). Default (prove-scale DIET#10): ADAPTIVE — spend the
/// memory the process actually has left (cgroup limit minus current VmRSS,
/// minus the digest tree the encode is about to materialize, minus a
/// headroom), clamped to [2 GiB, 10 GiB]. The fixed 4608 MiB default held
/// the fib-e21 top chop (mu=22, nu=6: per-column carousel 8n + extender
/// set 14n = 1.4 GiB) to a 4-column wave — 4 of 16 threads for 499 s of
/// extend — while the box had ~7 GiB free; at e20/e18 the adaptive budget
/// widens the wave to 12-32 columns. Wave width never affects output
/// (absorb runs per 4-column group in column order; pinned by
/// commit_deterministic_across_thread_counts and the new
/// wave_width_byte_identical pin).
fn enc_wave_budget() -> usize {
    // [DIET#10 test hook] force a wave budget (0 restores the default
    // policy); used by wave_width_byte_identical to pin that the wave
    // width never changes a byte of the commitment.
    let o = WAVE_BUDGET_OVERRIDE.with(|c| c.get());
    if o != 0 {
        return o;
    }
    // env override read per call (called a handful of times per prove; the
    // adaptive path must see the CURRENT VmRSS, so nothing is cached)
    if let Some(mb) = std::env::var("MAGNETAR_ENC_WAVE_MB")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
    {
        return mb * (1 << 20);
    }
    const MIN_B: usize = 2 << 30;
    const MAX_B: usize = 10 << 30;
    const HEADROOM_B: usize = 1 << 30;
    let rss = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<usize>().ok())
                .map(|kb| kb * 1024)
        })
        .unwrap_or(0);
    let limit = cgroup_mem_limit().unwrap_or(usize::MAX);
    let avail = limit.saturating_sub(rss).saturating_sub(HEADROOM_B);
    avail.clamp(MIN_B, MAX_B)
}

/// cgroup v2/v1 memory limit in bytes, if readable and finite.
fn cgroup_mem_limit() -> Option<usize> {
    if let Ok(s) = std::fs::read_to_string("/sys/fs/cgroup/memory.max") {
        let s = s.trim();
        if s != "max" {
            return s.parse::<usize>().ok();
        }
        return None;
    }
    if let Ok(s) = std::fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes") {
        let v = s.trim().parse::<usize>().ok()?;
        // v1 reports ULONG_MAX-ish on unlimited; treat >= 1 TiB as none
        if v < (1usize << 40) {
            return Some(v);
        }
    }
    None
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
        let _g = crate::commit::ENCODE_THREADS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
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

    fn row_bytes_of(row: &[K]) -> Vec<u8> {
        let mut out = Vec::with_capacity(row.len() * 16);
        for x in row {
            out.extend_from_slice(&x.canonical_bytes());
        }
        out
    }

    #[test]
    fn row_opening_and_verification() {
        let mut s = 5u64;
        let (mu, nu) = (3u32, 3u32);
        let T: Vec<K> = (0..(1 << (mu + nu))).map(|_| rand_k(&mut s)).collect();
        let (root, m) = commit(&T, &LigeritoParams::new(vec![(mu, nu)], 4));
        let queries = [0usize, 5, 17, 31];
        let opened = m.open_rows(&queries, &T);
        for (t, &q) in queries.iter().enumerate() {
            let rb = row_bytes_of(&opened[t].0);
            assert!(verify_row(&root, q, &rb, &opened[t].1));
            // tampered row fails
            let mut bad = rb.clone();
            bad[3] ^= 0x40;
            assert!(!verify_row(&root, q, &bad, &opened[t].1));
            // wrong index fails
            assert!(!verify_row(&root, q ^ 1, &rb, &opened[t].1));
            // tampered path fails
            if !opened[t].1.is_empty() {
                let mut p = opened[t].1.clone();
                p[0][0] ^= 1;
                assert!(!verify_row(&root, q, &rb, &p));
            }
        }
    }

    #[test]
    fn params_validation() {
        assert!(LigeritoParams::new(vec![(4, 3), (2, 2)], 4)
            .validate()
            .is_ok());
        assert!(LigeritoParams::new(vec![(4, 3), (3, 2)], 4)
            .validate()
            .is_err());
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

    /// [scale-memory] the STREAMING encode (virtual matrix) is byte-identical
    /// to the materialized encode: same root, same leaf digests, same opened
    /// rows/paths — so the same commitment and proof for any table.
    #[test]
    fn streaming_encode_matches_materialized() {
        let mut s = 7u64;
        for &(mu, nu) in &[(5u32, 6u32), (6, 6), (4, 7)] {
            let T: Vec<K> = (0..(1usize << (mu + nu))).map(|_| rand_k(&mut s)).collect();
            set_stream_cols_max_bytes(usize::MAX);
            let m0 = encode_matrix(&T, mu, nu, 3);
            set_stream_cols_max_bytes(1); // force the streaming path
            let m1 = encode_matrix(&T, mu, nu, 3);
            set_stream_cols_max_bytes(0);
            assert_eq!(m1.root(), m0.root(), "root at ({mu},{nu})");
            assert_eq!(m1.leaves(), m0.leaves(), "leaves at ({mu},{nu})");
            assert_eq!(m1.rows_total, m0.rows_total);
            let queries: Vec<usize> = (0..17).map(|i| i * 7919 % m0.rows_total).collect();
            let o0 = m0.open_rows(&queries, &T);
            let o1 = m1.open_rows(&queries, &T);
            for (t, &q) in queries.iter().enumerate() {
                assert_eq!(o0[t].0, o1[t].0, "row {q} at ({mu},{nu})");
                assert_eq!(o0[t].1, o1[t].1, "path {q} at ({mu},{nu})");
                // and the row matches the materialized codeword directly
                assert_eq!(o0[t].0, m0.row(q), "row vs cols {q} at ({mu},{nu})");
                let rb: Vec<u8> = o0[t]
                    .0
                    .iter()
                    .flat_map(|k| k.canonical_bytes().to_vec())
                    .collect();
                assert!(
                    verify_row(&m0.root(), q, &rb, &o0[t].1),
                    "verify {q} at ({mu},{nu})"
                );
                assert!(
                    verify_row(&m1.root(), q, &rb, &o1[t].1),
                    "stream verify {q}"
                );
            }
        }
    }

    /// [DIET#10 pin] the streaming encode's WAVE WIDTH never changes a byte:
    /// at forced budgets selecting different waves (4/8/16/32 columns in
    /// flight), the root, leaf digests and opened rows are identical — the
    /// adaptive budget is a pure wall/RSS knob.
    #[test]
    fn wave_width_byte_identical() {
        let mut s = 11u64;
        let (mu, nu) = (6u32, 6u32); // 64 columns: waves 4/8/16/32 all divide
        let T: Vec<K> = (0..(1usize << (mu + nu))).map(|_| rand_k(&mut s)).collect();
        set_stream_cols_max_bytes(1); // force streaming
        let queries: Vec<usize> = (0..13).map(|i| i * 4801 % (8usize << mu)).collect();
        let mut ref_root = None;
        // per-column footprint at lir=3: rows_total + 14n = (8+14)*2^6 K
        // entries -> force budgets that select each width in turn
        let per_col_k = (8 + 14) * (1usize << mu);
        for &w in &[4usize, 8, 16, 32] {
            // budget that admits exactly width w (wave w and below fit;
            // anything wider misses): w*per_col + w*1*6n fits, 2w does not
            let budget_bytes = (w * per_col_k + w * 6 * (1usize << mu)) * 16;
            set_wave_budget_bytes(budget_bytes);
            let m = encode_matrix(&T, mu, nu, 3);
            let root = m.root();
            match ref_root {
                None => {
                    ref_root = Some((root, m.leaves().to_vec()));
                }
                Some((r0, ref leaves0)) => {
                    assert_eq!(root, r0, "root differs at forced wave {w}");
                    assert_eq!(m.leaves(), &leaves0[..], "leaves differ at forced wave {w}");
                }
            }
            let opened = m.open_rows(&queries, &T);
            for (t, &q) in queries.iter().enumerate() {
                let rb: Vec<u8> = opened[t]
                    .0
                    .iter()
                    .flat_map(|k| k.canonical_bytes().to_vec())
                    .collect();
                assert!(
                    verify_row(&root, q, &rb, &opened[t].1),
                    "row verify fails at forced wave {w}"
                );
            }
        }
        set_wave_budget_bytes(0);
        set_stream_cols_max_bytes(0);
    }
}
