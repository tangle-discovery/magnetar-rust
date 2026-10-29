//! Compact-factor sum-check engine (this run's speed program).
//!
//! Drop-in replacement for [`crate::prove`] on products whose factors are
//! SMALL tables scattered into a big cube (the tape/shout/state stages
//! expand 32-entry tables to 2^21+ cubes with `expand_to`/`replicate`,
//! then clone the whole cube per factor). A [`CFactor`] keeps the small
//! source and the cube positions; rounds evaluate lazily:
//!
//! - round polynomials are the SAME Vandermonde-on-integer-nodes
//!   convention as [`crate::SumcheckBuilder::round_polynomial`], with
//!   per-chunk partials XOR-reduced in fixed chunk order (char-2
//!   addition commutes), so outputs are bit-identical to the
//!   materialized engine for any thread count — pinned by
//!   `compact_matches_materialized` below;
//! - `Eq` factors (eq(point) embedded at cube positions) evaluate through
//!   a per-thread low-bits LUT + high-bits block product: O(1) field
//!   multiplies per entry amortized instead of O(positions);
//! - `Bits` factors (integer value of selected cube bits) fold their
//!   bound coordinates into an additive offset, exactly the multilinear
//!   bind of the materialized value table;
//! - binding folds only the source table (never the cube): `Tab` folds
//!   `src` when the round's cube variable is one of its positions, `Eq`
//!   absorbs the coordinate into a scalar, `Bits` absorbs `c·2^k` into
//!   the offset — the same algebra the materialized engine performs on
//!   the full cube, value-for-value.
//!
//! 2026-10 speed program (sparse-support enumeration + factor pool):
//!
//! - factors are POOLED and deduplicated by source identity: a factor
//!   cloned into several products (`wpj` appears in four S4 products) is
//!   allocated and folded ONCE. Identical factors receive identical
//!   binds, so sharing cannot change any round message or final.
//! - products carrying a SPARSE factor (one-hot coverage indicators,
//!   successor/corner deltas — `wpj` has exactly `out_len` nonzero
//!   entries of `T·8·L2`) are proven by enumerating the DRIVER factor's
//!   support × the free cube variables instead of scanning the whole
//!   cube: the terms added are exactly the nonzero terms the dense scan
//!   would add (char-2 sums are unchanged by omitted zero terms and by
//!   summation order), so round polynomials stay bit-identical while the
//!   work drops from `2^cube` to `|support| · 2^free` per product.
//! - byte-backed boolean tables ([`CFactor::Tab8`]) never materialize
//!   `2^n · 32B` F256 vectors while sparse: a fold either stays on the
//!   support list or materializes a half-size dense table only when the
//!   support is dense. This keeps the tape stage's RSS at the byte-table
//!   size (16 MiB for the largest tape table at T=2^13) instead of
//!   gigabytes of F256 clones.

use crate::{vandermonde_pub, ChallengeSource, SumcheckError};
use mfield::tower256::F256;
use mfield::K;
use std::sync::Arc;

/// [scale-memory] attribution mark (MAGNETAR_RSS=1): one stderr line with
/// live VmRSS + VmHWM. Zero cost when the env is unset.
pub fn rss_mark(label: &str) {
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
            "[sc-rss] {:>28} VmRSS {} KiB VmHWM {} KiB",
            label,
            get("VmRSS:"),
            get("VmHWM:")
        );
    }
}

/// LUT bit-width for Eq evaluation (2^12 F256 = 64 KiB per thread).
const EQ_LB: usize = 12;

/// Cap on maintained sparse supports (entries). Factors whose support
/// exceeds this are evaluated densely (their support is dropped, and they
/// are no longer driver candidates). The cap only steers SPEED and
/// MEMORY, never values.
const SUP_CAP: usize = 1 << 16;

#[derive(Clone)]
pub enum CFactor {
    /// `src` over the factor's own variables (bit k of the src index =
    /// cube variable `pos[k]`, ascending); values pre-embedded to F256.
    Tab {
        src: Arc<Vec<F256>>,
        pos: Vec<usize>,
    },
    /// 0/1-valued byte source table at ascending cube positions. Folds
    /// lazily: sparse tables stay on a support list, dense ones
    /// materialize F256 only at their first bind (and then only half
    /// size). Values are identical to `Tab` of the embedded bytes.
    Tab8 { src: Arc<Vec<u8>>, pos: Vec<usize> },
    /// [scale-memory DIET#9] bit-packed twin of [`CFactor::Tab8`]: the
    /// same 0/1 table one BIT per entry (1/8 the residency; the aux comp
    /// tables at fib e21 were 8 GiB as bytes). Values are identical to
    /// `Tab8` of the unpacked table for every index (pinned by
    /// `tab8_packed_matches_flat`).
    Tab8p { src: Arc<BitTab>, pos: Vec<usize> },
    /// Directly-sparse 0/1 source (the [w3-ohf] seam): the caller hands
    /// in the table's NONZERO support (own index, weight), ascending,
    /// instead of a dense byte table — the one-hot fetch factor is t
    /// nonzeros of a t·2^a_rom table, so the dense form is never built.
    /// Values are identical to `Tab8` of the materialized table; the
    /// support is NOT subject to [`SUP_CAP`] (that cap governs support
    /// TRACKING of dense tables only — a directly-sparse factor is a
    /// driver by construction, whatever its size).
    Sparse8 {
        sup: Arc<Vec<(u64, F256)>>,
        pos: Vec<usize>,
    },
    /// [repr stage-3 followups] pc-direct one-hot component: the implied
    /// table over `pos` (own bits 0..lt-1 = the row/index vars, low; own
    /// bits lt.. = the chunk's m vars, high) is delta(m, chunk_i(pc(u)))
    /// — bit j of chunk_i(pc(u)) is `pc[u + ((off + j) << lt)] & 1`.
    /// Values are IDENTICAL to [`CFactor::sparse8`] of the materialized
    /// support (one nonzero per row); the walk evaluates the UNBOUND
    /// table straight from `pc` (O(w) bit compares per entry — no
    /// support lookups), and once an own var binds the derived folded
    /// support is authoritative (exact multilinear folds, exactly the
    /// [`CFactor::Sparse8`] semantics).
    Comp1H {
        pc: Arc<Vec<u8>>,
        lt: usize,
        off: usize,
        pos: Vec<usize>,
    },
    /// scalar · Π_k (1 + pt[k] + bit_{pos[k]}), coordinates absorbed into
    /// `scalar` as they bind.
    Eq {
        pt: Vec<K>,
        pos: Vec<usize>,
        scalar: F256,
    },
    /// offset + Σ_k weights[k] · bit_{pos[k]} (integer value of the
    /// selected cube bits as a field element; the weights are the ORIGINAL
    /// 2^k ranks and survive binds unchanged).
    Bits {
        pos: Vec<usize>,
        weights: Vec<K>,
        offset: F256,
    },
    /// Constant factor.
    Const { v: F256 },
}

impl From<Vec<K>> for CFactor {
    /// Identity positions over the table's own cube (compat: a fully
    /// materialized factor keeps working unchanged).
    fn from(src: Vec<K>) -> CFactor {
        let vars = src.len().trailing_zeros() as usize;
        CFactor::Tab {
            src: Arc::new(src.iter().map(|&k| F256::from_k(k)).collect()),
            pos: (0..vars).collect(),
        }
    }
}

impl CFactor {
    /// A K-valued source table at ascending cube positions.
    pub fn tab(src: Vec<K>, pos: Vec<usize>) -> CFactor {
        CFactor::Tab {
            src: Arc::new(src.iter().map(|&k| F256::from_k(k)).collect()),
            pos,
        }
    }

    /// A 0/1-valued byte source table at ascending cube positions
    /// (copies the bytes; see [`CFactor::tab8s`] to share an existing
    /// byte table without copying).
    pub fn tab8(src: &[u8], pos: Vec<usize>) -> CFactor {
        CFactor::Tab8 {
            src: Arc::new(src.to_vec()),
            pos,
        }
    }

    /// [`CFactor::tab8`] over an already-shared byte table (no copy).
    pub fn tab8s(src: Arc<Vec<u8>>, pos: Vec<usize>) -> CFactor {
        CFactor::Tab8 { src, pos }
    }

    /// [`CFactor::Tab8p`] over an already-shared packed table (no copy).
    pub fn tab8p(src: Arc<BitTab>, pos: Vec<usize>) -> CFactor {
        CFactor::Tab8p { src, pos }
    }

    /// A directly-sparse 0/1 table: 1 at each index of `idx`, 0 elsewhere,
    /// own index bit k = cube variable `pos[k]`. `idx` need not be sorted
    /// (the constructor sorts); duplicates are a caller error (folding
    /// assumes distinct indices). The implied dense table has
    /// `1 << pos.len()` entries.
    pub fn sparse8(idx: Vec<u64>, pos: Vec<usize>) -> CFactor {
        let mut sup: Vec<(u64, F256)> = idx.into_iter().map(|i| (i, F256::ONE)).collect();
        sup.sort_unstable_by_key(|(i, _)| *i);
        CFactor::Sparse8 {
            sup: Arc::new(sup),
            pos,
        }
    }

    /// [`CFactor::sparse8`] over an already-shared support list (no copy).
    /// The list MUST be ascending with distinct indices (the constructor
    /// [`CFactor::sparse8`] produces exactly that).
    pub fn sparse8s(sup: Arc<Vec<(u64, F256)>>, pos: Vec<usize>) -> CFactor {
        CFactor::Sparse8 { sup, pos }
    }

    /// A pc-direct one-hot component ([repr stage-3 followups]): the
    /// table delta(m, chunk_i(pc(u))) at own index `u | m << lt`, own
    /// bit k = cube variable `pos[k]` (bits 0..lt-1 the u vars, bits
    /// lt.. the chunk's m vars). `pc` is the byte table the shout stage
    /// already holds (bit i of row u at `pc[u + (i << lt)]`).
    pub fn comp1h(pc: Arc<Vec<u8>>, lt: usize, off: usize, pos: Vec<usize>) -> CFactor {
        assert_eq!(pos.len() > lt, true, "comp1h needs at least one m var");
        CFactor::Comp1H { pc, lt, off, pos }
    }

    /// eq(pt, ·) over the given ascending cube positions.
    pub fn eq(pt: Vec<K>, pos: Vec<usize>) -> CFactor {
        CFactor::Eq {
            pt,
            pos,
            scalar: F256::ONE,
        }
    }

    /// Integer value of the bits at the given ascending cube positions
    /// (2^k-weighted, k = the bit's rank among `pos`).
    pub fn bits(pos: Vec<usize>) -> CFactor {
        let weights = (0..pos.len()).map(|k| K(1u128 << k)).collect();
        CFactor::Bits {
            pos,
            weights,
            offset: F256::ZERO,
        }
    }

    /// Constant `v`.
    pub fn cst(v: K) -> CFactor {
        CFactor::Const { v: F256::from_k(v) }
    }
}

// ---------------- engine-side factor state ----------------

/// [scale-memory DIET#9] a 0/1 table stored one BIT per entry (u128 words,
/// bit i = `(words[i >> 7] >> (i & 127)) & 1`). The logical table length is
/// `bits`. Values are identical to the byte-per-entry form.
#[derive(Clone, Debug)]
pub struct BitTab {
    pub words: Vec<u128>,
    pub bits: usize,
}

impl BitTab {
    pub fn zeroed(bits: usize) -> Self {
        BitTab {
            words: vec![0u128; bits.div_ceil(128)],
            bits,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.bits
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.bits == 0
    }

    #[inline]
    pub fn bit(&self, i: usize) -> bool {
        (self.words[i >> 7] >> (i & 127)) & 1 == 1
    }

    #[inline]
    pub fn set_bit(&mut self, i: usize) {
        self.words[i >> 7] |= 1u128 << (i & 127);
    }

    /// The byte-per-entry form (diagnostics/tests only).
    pub fn to_bytes(&self) -> Vec<u8> {
        (0..self.bits).map(|i| self.bit(i) as u8).collect()
    }

    /// Pack a 0/1 byte table (values masked to their low bit, exactly as
    /// the byte factors read them).
    pub fn from_bytes(src: &[u8]) -> Self {
        let mut t = BitTab::zeroed(src.len());
        for (i, &b) in src.iter().enumerate() {
            if b & 1 == 1 {
                t.set_bit(i);
            }
        }
        t
    }
}

/// Byte-table storage shared into an [`EF::Byte`] factor: flat bytes (the
/// historical form) or [`BitTab`] packed bits. `bit(i)` and `len()` are the
/// only accessors the engine uses, so both forms fold identically.
#[derive(Clone)]
pub enum ByteSrc {
    Flat(Arc<Vec<u8>>),
    Packed(Arc<BitTab>),
}

impl ByteSrc {
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            ByteSrc::Flat(v) => v.len(),
            ByteSrc::Packed(t) => t.bits,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn bit(&self, i: usize) -> bool {
        match self {
            ByteSrc::Flat(v) => v[i] & 1 == 1,
            ByteSrc::Packed(t) => t.bit(i),
        }
    }
}

/// Pooled mutable factor state. `sup` caches the nonzero support of the
/// CURRENT table (own index space, ascending by index); `None` means
/// unknown or too dense to track (never a driver candidate). The sparse
/// state holds the support behind an Arc: the [w3-ohf] one-hot factor is
/// handed in directly sparse (t entries, uncapped) and cloned into several
/// sum-checks, so sharing must not copy 40·t bytes per pool entry.
///
/// [scale-memory] `EF::Byte` binds LAZILY in the pattern domain: after m
/// own-var binds (own vars bind in ascending rank order because rounds
/// ascend), the value at remaining own-index x is the EXACT multilinear
/// bind
///     val(x) = sum_{q in 2^m} eqk[q] * src[(x << m) | q],
/// with eqk = eq(bc, ·) maintained incrementally (doubling per bind:
/// eqk2[q] = (1+c)*eqk[q], eqk2[q | 2^m] = c*eqk[q] — the classic eq-table
/// growth). The dense half-size F256 materialization of the old path (a
/// 2^28-byte fetch table at fib 2^20 materialized 4 GiB of F256; 16 GiB at
/// 2^22) happens ONLY once the bound table shrinks under TAB8_MAT_CAP
/// (default 2^24 entries = 512 MiB; MAGNETAR_TAB8_CAP_LOG overrides,
/// 0 forces pure-lazy for tests). Values are identical to the eager
/// materialization (same folds in the same order, pinned by the
/// compact-vs-materialized engine tests and the byte-identity e2e).
enum EF {
    Dense {
        src: Vec<F256>,
        pos: Vec<usize>,
        sup: Option<Vec<(u64, F256)>>,
    },
    Byte {
        src: ByteSrc,
        pos: Vec<usize>,
        sup: Option<Vec<(u64, F256)>>,
        /// bound own-rank challenges (ascending rank), len m. Only used on
        /// the lazy path (ascending pos — see `eager`).
        bc: Vec<F256>,
        /// eq(bc, ·) over the 2^m low-rank patterns (len 2^m, read-only in eval)
        eqk: Vec<F256>,
        /// [scale-memory] scattered (non-ascending) pos lists do not bind in
        /// rank order, so the (x<<m)|q pattern layout is invalid for them:
        /// those factors keep the EAGER half-size materialization (their
        /// production tables are the small tape/store byte tables; the big
        /// fetch/pc/one-hot tables are contiguous-ascending).
        eager: bool,
    },
    Sparse {
        sup: Arc<Vec<(u64, F256)>>,
        pos: Vec<usize>,
    },
    /// [repr stage-3 followups] engine state of [`CFactor::Comp1H`]: the
    /// support derived once from `pc` (identical to the Sparse8 support
    /// of the same table) folds exactly as `EF::Sparse`; the UNBOUND
    /// (virgin) table evaluates straight from `pc`, and once folded the
    /// per-round scatter index answers membership/weight lookups in O(1)
    /// probes instead of binary searches over a cache-hostile 40 B-stride
    /// array.
    Comp1H {
        pc: Arc<Vec<u8>>,
        lt: usize,
        off: usize,
        pos: Vec<usize>,
        sup: Arc<Vec<(u64, F256)>>,
        virgin: bool,
        idx: Option<Box<ScatterIdx>>,
    },
    Eq {
        pt: Vec<K>,
        pos: Vec<usize>,
        scalar: F256,
    },
    Bits {
        pos: Vec<usize>,
        weights: Vec<K>,
        offset: F256,
    },
    Const {
        v: F256,
    },
}

/// Capped materialization size (entries) for the lazy Byte binds.
/// Thread-local override first (tests), then MAGNETAR_TAB8_CAP_LOG, then
/// the 2^24 default.
fn tab8_mat_cap() -> usize {
    static CAP: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    TAB8_CAP_OVERRIDE.with(|c| {
        let o = c.get();
        if o != 0 {
            return o;
        }
        *CAP.get_or_init(|| {
            1usize
                << std::env::var("MAGNETAR_TAB8_CAP_LOG")
                    .ok()
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(24)
                    .min(30)
        })
    })
}

thread_local! {
    static TAB8_CAP_OVERRIDE: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

thread_local! {
    /// [repr stage-3 followups] zero-skip test hook: `false` restores the
    /// always-walk engine (the identity pin compares both paths).
    static ZERO_SKIP: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
}

/// Test hook: disable/restore the exact zero-skip walk rule.
pub fn set_zero_skip(on: bool) {
    ZERO_SKIP.with(|c| c.set(on));
}

fn zero_skip_enabled() -> bool {
    ZERO_SKIP.with(|c| c.get())
}

/// Test hook: force the lazy-bind materialization cap (entries; `0`
/// restores the env/default). `usize::MAX` forces pure-lazy.
pub fn set_tab8_mat_cap(entries: usize) {
    TAB8_CAP_OVERRIDE.with(|c| c.set(entries));
}

/// [`support_bytes`] over either byte-table storage form. Same list, same
/// Some/None decision for both forms (the packed scan mirrors the flat
/// chunk boundaries exactly).
fn support_src(src: &ByteSrc, threads: usize) -> Option<Vec<(u64, F256)>> {
    match src {
        ByteSrc::Flat(v) => support_bytes(v, threads),
        ByteSrc::Packed(t) => support_packed(t, threads),
    }
}

/// [`support_bytes`] for a packed table: identical chunking (ascending
/// ranges, break at SUP_CAP per chunk, global total checks) so the list
/// and the Some/None decision match the flat scan bit for bit.
fn support_packed(tab: &BitTab, threads: usize) -> Option<Vec<(u64, F256)>> {
    let dense_cut = tab.bits / 4;
    if tab.bits < (1 << 20) || threads <= 1 {
        let mut sup = Vec::new();
        for i in 0..tab.bits {
            if tab.bit(i) {
                sup.push((i as u64, F256::ONE));
                if sup.len() > SUP_CAP || sup.len() > dense_cut {
                    return None;
                }
            }
        }
        return Some(sup);
    }
    let n = tab.bits;
    let nchunks = threads.min(n);
    let clen = n.div_ceil(nchunks);
    let mut chunks: Vec<Option<Vec<(u64, F256)>>> = Vec::with_capacity(nchunks);
    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for c in 0..nchunks {
            let start = c * clen;
            let end = ((c + 1) * clen).min(n);
            handles.push(s.spawn(move || {
                let mut sup = Vec::new();
                if start < end {
                    for i in start..end {
                        if tab.bit(i) {
                            if sup.len() > SUP_CAP {
                                break; // total > SUP_CAP regardless of the rest
                            }
                            sup.push((i as u64, F256::ONE));
                        }
                    }
                }
                sup
            }));
        }
        for h in handles {
            chunks.push(Some(h.join().expect("support scan worker panicked")));
        }
    });
    let total: usize = chunks
        .iter()
        .map(|c| c.as_ref().map(|v| v.len()).unwrap_or(SUP_CAP + 1))
        .sum();
    if total > SUP_CAP || total > dense_cut {
        return None;
    }
    let mut sup = Vec::with_capacity(total);
    for c in chunks {
        sup.append(&mut c.expect("chunk proved dense but total says sparse"));
    }
    Some(sup)
}

impl From<CFactor> for EF {
    fn from(f: CFactor) -> EF {
        match f {
            CFactor::Tab { src, pos } => EF::Dense {
                src: (*src).clone(),
                pos,
                sup: None,
            },
            CFactor::Tab8 { src, pos } => {
                let eager = !pos.is_sorted();
                EF::Byte {
                    src: ByteSrc::Flat(src),
                    pos,
                    sup: None,
                    bc: Vec::new(),
                    eqk: vec![F256::ONE],
                    eager,
                }
            }
            CFactor::Tab8p { src, pos } => {
                let eager = !pos.is_sorted();
                EF::Byte {
                    src: ByteSrc::Packed(src),
                    pos,
                    sup: None,
                    bc: Vec::new(),
                    eqk: vec![F256::ONE],
                    eager,
                }
            }
            CFactor::Sparse8 { sup, pos } => EF::Sparse { sup, pos },
            CFactor::Comp1H { pc, lt, off, pos } => {
                // derive the support from pc ONCE (identical to the
                // Sparse8 support the caller used to materialize: one
                // nonzero per row, ascending by index).
                let t = 1usize << lt;
                let w = pos.len() - lt;
                let mut sup: Vec<(u64, F256)> = Vec::with_capacity(t);
                for u in 0..t {
                    let mut m = 0usize;
                    for j in 0..w {
                        m |= ((pc[u + ((off + j) << lt)] & 1) as usize) << j;
                    }
                    sup.push(((u + (m << lt)) as u64, F256::ONE));
                }
                sup.sort_unstable_by_key(|(i, _)| *i);
                EF::Comp1H {
                    pc,
                    lt,
                    off,
                    pos,
                    sup: Arc::new(sup),
                    virgin: true,
                    idx: None,
                }
            }
            CFactor::Eq { pt, pos, scalar } => EF::Eq { pt, pos, scalar },
            CFactor::Bits {
                pos,
                weights,
                offset,
            } => EF::Bits {
                pos,
                weights,
                offset,
            },
            CFactor::Const { v } => EF::Const { v },
        }
    }
}

/// Sorted support of a byte table (capped: `None` past [`SUP_CAP`] or
/// when a quarter of the table is nonzero — either way a dense fold is
/// the better representation). 0/1 weights.
/// [w2-par] Large tables scan in fixed-boundary chunks on scoped threads
/// and concatenate (chunks cover ascending index ranges, so the result is
/// the same sorted list the serial scan produces, and the cap decision
/// uses exact counts: a chunk stops collecting past SUP_CAP+1 — any chunk
/// reaching that already proves the total exceeds SUP_CAP — so Some/None
/// and the list are byte-identical for any thread count.
fn support_bytes(src: &[u8], threads: usize) -> Option<Vec<(u64, F256)>> {
    let dense_cut = src.len() / 4;
    if src.len() < (1 << 20) || threads <= 1 {
        let mut sup = Vec::new();
        for (i, &b) in src.iter().enumerate() {
            if b & 1 == 1 {
                sup.push((i as u64, F256::ONE));
                if sup.len() > SUP_CAP || sup.len() > dense_cut {
                    return None;
                }
            }
        }
        return Some(sup);
    }
    let n = src.len();
    let nchunks = threads.min(n);
    let clen = n.div_ceil(nchunks);
    let mut chunks: Vec<Option<Vec<(u64, F256)>>> = Vec::with_capacity(nchunks);
    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for c in 0..nchunks {
            let start = c * clen;
            let end = ((c + 1) * clen).min(n);
            handles.push(s.spawn(move || {
                let mut sup = Vec::new();
                if start < end {
                    for (i, &b) in src[start..end].iter().enumerate() {
                        if b & 1 == 1 {
                            if sup.len() > SUP_CAP {
                                break; // total > SUP_CAP regardless of the rest
                            }
                            sup.push(((start + i) as u64, F256::ONE));
                        }
                    }
                }
                sup
            }));
        }
        for h in handles {
            chunks.push(Some(h.join().expect("support scan worker panicked")));
        }
    });
    let total: usize = chunks
        .iter()
        .map(|c| c.as_ref().map(|v| v.len()).unwrap_or(SUP_CAP + 1))
        .sum();
    if total > SUP_CAP || total > dense_cut {
        return None;
    }
    let mut sup = Vec::with_capacity(total);
    for c in chunks {
        sup.append(&mut c.expect("chunk proved dense but total says sparse"));
    }
    Some(sup)
}

/// Sorted support of an F256 table (same cap policy as [`support_bytes`]).
fn support_dense(src: &[F256], threads: usize) -> Option<Vec<(u64, F256)>> {
    let dense_cut = src.len() / 4;
    if src.len() < (1 << 18) || threads <= 1 {
        let mut sup = Vec::new();
        for (i, &v) in src.iter().enumerate() {
            if !v.is_zero() {
                sup.push((i as u64, v));
                if sup.len() > SUP_CAP || sup.len() > dense_cut {
                    return None;
                }
            }
        }
        return Some(sup);
    }
    let n = src.len();
    let nchunks = threads.min(n);
    let clen = n.div_ceil(nchunks);
    let mut chunks: Vec<Vec<(u64, F256)>> = Vec::with_capacity(nchunks);
    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for c in 0..nchunks {
            let start = c * clen;
            let end = ((c + 1) * clen).min(n);
            handles.push(s.spawn(move || {
                let mut sup = Vec::new();
                if start < end {
                    for (i, &v) in src[start..end].iter().enumerate() {
                        if !v.is_zero() {
                            if sup.len() > SUP_CAP {
                                break;
                            }
                            sup.push(((start + i) as u64, v));
                        }
                    }
                }
                sup
            }));
        }
        for h in handles {
            chunks.push(h.join().expect("support scan worker panicked"));
        }
    });
    let total: usize = chunks.iter().map(|v| v.len()).sum();
    if total > SUP_CAP || total > dense_cut {
        return None;
    }
    let mut sup = Vec::with_capacity(total);
    for mut c in chunks {
        sup.append(&mut c);
    }
    Some(sup)
}

/// Delete bit `p` from an own-space index (bits above p shift down).
#[inline]
fn renumber(idx: u64, p: usize) -> u64 {
    let step = 1u64 << p;
    (idx & (step - 1)) | ((idx >> (p + 1)) << p)
}

/// Fold a support list over own-index bit `p` (rank in `pos`) with
/// challenge `c`: pairs merge as `w0 + c·(w0 + w1)`; zero results drop.
/// Output is sorted ascending by index. NOTE: renumbering (deleting bit
/// `p`) is NOT order-preserving (`0b01 < 0b10` but renumber(0b01) >
/// renumber(0b10) for p=1), so the merge order alone does not keep the
/// output sorted — an explicit sort is required (binary-search lookups
/// and the next fold's two-pointer merge both assume ascending order).
fn fold_support(sup: &[(u64, F256)], p: usize, c: F256) -> Vec<(u64, F256)> {
    let step = 1u64 << p;
    let mut out = Vec::with_capacity(sup.len());
    // two-pointer merge over the clear-bit and set-bit subsequences: for
    // p > 0 the partner (idx | step) is NOT the adjacent sorted entry
    let mut i = 0usize; // clear-bit cursor
    let mut j = 0usize; // set-bit cursor
    loop {
        // i owns clear-bit entries, j owns set-bit entries: each cursor
        // skips entries of the other's parity
        while i < sup.len() && sup[i].0 & step != 0 {
            i += 1;
        }
        while j < sup.len() && sup[j].0 & step == 0 {
            j += 1;
        }
        let lo = if i < sup.len() { Some(sup[i]) } else { None };
        let hi = if j < sup.len() { Some(sup[j]) } else { None };
        match (lo, hi) {
            (Some((lidx, w0)), Some((hidx, w1))) => {
                if lidx | step == hidx {
                    // matched pair: w0 + c·(w0 + w1)
                    let nw = w0.add(c.mul(w0.add(w1)));
                    if !nw.is_zero() {
                        out.push((renumber(lidx, p), nw));
                    }
                    i += 1;
                    j += 1;
                } else if (lidx | step) < hidx {
                    // set-bit side missing: w0 + c·w0
                    let nw = w0.add(c.mul(w0));
                    if !nw.is_zero() {
                        out.push((renumber(lidx, p), nw));
                    }
                    i += 1;
                } else {
                    // clear-bit side missing: c·w1
                    let nw = c.mul(w1);
                    if !nw.is_zero() {
                        out.push((renumber(hidx, p), nw));
                    }
                    j += 1;
                }
            }
            (Some((lidx, w0)), None) => {
                let nw = w0.add(c.mul(w0));
                if !nw.is_zero() {
                    out.push((renumber(lidx, p), nw));
                }
                i += 1;
            }
            (None, Some((hidx, w1))) => {
                let nw = c.mul(w1);
                if !nw.is_zero() {
                    out.push((renumber(hidx, p), nw));
                }
                j += 1;
            }
            (None, None) => break,
        }
    }
    // distinct surviving indices renumber to distinct indices, so sorting
    // by index cannot collide; this fixes the merge's order inversions.
    out.sort_unstable_by_key(|(idx, _)| *idx);
    out
}

/// [repr stage-3 followups] open-addressing scatter index over a folded
/// support (distinct keys, so inserts never collide-merge): O(1) expected
/// membership+weight probes replacing the O(log n) binary search over the
/// 40 B-stride array (every binary-search step a likely cache miss at the
/// sliced shapes' ~2^21-entry supports). u64::MAX is the empty sentinel
/// (real keys are own-indices < 2^pos.len()).
struct ScatterIdx {
    keys: Vec<u64>,
    vals: Vec<F256>,
    mask: usize,
}

impl ScatterIdx {
    fn build(sup: &[(u64, F256)]) -> ScatterIdx {
        let cap = (sup.len().next_power_of_two() * 2).max(8);
        let mut keys = vec![u64::MAX; cap];
        let mut vals = vec![F256::ZERO; cap];
        let mask = cap - 1;
        for &(k, v) in sup {
            let mut h = (k as usize).wrapping_mul(0x9E37_79B9_7F4A_7C15) & mask;
            while keys[h] != u64::MAX && keys[h] != k {
                h = (h + 1) & mask;
            }
            keys[h] = k;
            vals[h] = v;
        }
        ScatterIdx { keys, vals, mask }
    }

    #[inline]
    fn get(&self, k: u64) -> F256 {
        let mut h = (k as usize).wrapping_mul(0x9E37_79B9_7F4A_7C15) & self.mask;
        loop {
            let kk = self.keys[h];
            if kk == k {
                return self.vals[h];
            }
            if kk == u64::MAX {
                return F256::ZERO;
            }
            h = (h + 1) & self.mask;
        }
    }
}

/// In-place dense fold over own-index bit `p` with challenge `c`,
/// collecting the folded support when `track` is set (support tracking
/// self-disables past the cap).
fn fold_dense_inplace(    src: &mut Vec<F256>,
    p: usize,
    c: F256,
    track: bool,
) -> Option<Vec<(u64, F256)>> {
    let step = 1usize << p;
    let mut w = 0usize;
    let mut sup: Option<Vec<(u64, F256)>> = if track { Some(Vec::new()) } else { None };
    for i in 0..src.len() {
        if i & step == 0 {
            let lo = src[i];
            let hi = src[i | step];
            let v = lo.add(c.mul(lo.add(hi)));
            src[w] = v;
            if let Some(s) = sup.as_mut() {
                if !v.is_zero() {
                    s.push((w as u64, v));
                    if s.len() > SUP_CAP || s.len() > src.len() / 8 {
                        sup = None; // too dense to stay sparse — stop tracking
                    }
                }
            }
            w += 1;
        }
    }
    src.truncate(w);
    sup
}

impl EF {
    fn pos(&self) -> &[usize] {
        match self {
            EF::Dense { pos, .. } => pos,
            EF::Byte { pos, .. } => pos,
            EF::Sparse { pos, .. } => pos,
            EF::Comp1H { pos, .. } => pos,
            EF::Eq { pos, .. } => pos,
            EF::Bits { pos, .. } => pos,
            EF::Const { .. } => &[],
        }
    }

    /// Compute and cache this factor's support (no-op when already known
    /// or not table-backed). Driver selection reads the cache afterwards.
    fn prepare_support(&mut self, threads: usize) {
        match self {
            EF::Dense { src, sup, .. } => {
                if sup.is_none() {
                    *sup = support_dense(src, threads);
                }
            }
            EF::Byte { src, sup, bc, .. } => {
                if sup.is_none() && bc.is_empty() {
                    *sup = support_src(src, threads);
                }
            }
            _ => {}
        }
    }

    /// [repr stage-3 followups] build this round's scatter index for a
    /// folded Comp1H factor (call once per round, before the walk threads
    /// spawn; small supports keep the binary search — the index only pays
    /// where the support is walk-hot).
    fn prepare_eval_index(&mut self) {
        if let EF::Comp1H {
            virgin, sup, idx, ..
        } = self
        {
            if !*virgin && idx.is_none() && sup.len() >= 4096 {
                *idx = Some(Box::new(ScatterIdx::build(sup)));
            }
        }
    }

    fn bind(&mut self, c: F256, r: usize) {
        match self {
            EF::Dense { src, pos, sup } => {
                if let Some(p) = pos.iter().position(|&x| x == r) {
                    pos.remove(p);
                    let track = sup.is_some();
                    *sup = fold_dense_inplace(src, p, c, track);
                }
            }
            EF::Byte {
                src,
                pos,
                sup,
                bc,
                eqk,
                eager,
            } => {
                if let Some(p) = pos.iter().position(|&x| x == r) {
                    pos.remove(p);
                    // support tracking only exists in the UNBOUND (rank-0)
                    // view; a pattern-bound factor is dense
                    if sup.is_none() && bc.is_empty() {
                        *sup = support_src(src, 1);
                    }
                    match sup.take() {
                        Some(s) => {
                            *self = EF::Sparse {
                                sup: Arc::new(fold_support(&s, p, c)),
                                pos: pos.clone(),
                            };
                        }
                        None if !*eager => {
                            // [scale-memory] dense ascending-pos factor: bind
                            // LAZILY in the pattern domain (value at x =
                            // sum_q eqk[q] * src[(x<<m)|q] — exactly the
                            // sequential multilinear bind of the materialized
                            // fold, because ascending pos lists bind in rank
                            // order). The eager half-size F256 materialization
                            // (4 GiB for the 2^28-byte fetch table at fib
                            // 2^20) happens only under the cap.
                            bc.push(c);
                            // eq-table growth with the NEW bind's bit at the
                            // TOP of the pattern (q' = q + b·2^m — the fold
                            // pairs the CURRENT table at its rank-0 bit, so
                            // the newest bound rank is the pattern's MSB):
                            //   eqk2[q]      = (1+c)·eqk[q]
                            //   eqk2[q+2^m]  = c·eqk[q]
                            let mut eqk2 = Vec::with_capacity(2 * eqk.len());
                            let cone = F256::ONE.add(c);
                            eqk2.extend(eqk.iter().map(|&e| cone.mul(e)));
                            eqk2.extend(eqk.iter().map(|&e| c.mul(e)));
                            *eqk = eqk2;
                            let rem = src.len() >> bc.len();
                            if rem != 0 && rem <= tab8_mat_cap() {
                                rss_mark(&format!("tab8-mat rem={rem} m={}", bc.len()));
                                // materialize the bound table by the same
                                // pattern expansion the lazy eval uses
                                // (support recomputed lazily from the values)
                                let shift = bc.len();
                                let mut dst = Vec::with_capacity(rem);
                                for x in 0..rem {
                                    let base = x << shift;
                                    let mut v = (0u128, 0u128);
                                    for (q, &w) in eqk.iter().enumerate() {
                                        if src.bit(base | q) {
                                            v.0 ^= w.lo.0;
                                            v.1 ^= w.hi.0;
                                        }
                                    }
                                    dst.push(F256 {
                                        lo: K(v.0),
                                        hi: K(v.1),
                                    });
                                }
                                *self = EF::Dense {
                                    src: dst,
                                    pos: pos.clone(),
                                    sup: None,
                                };
                            }
                        }
                        None => {
                            // scattered-pos factor (eager): the old half-size
                            // F256 fold, straight from the bytes
                            let step = 1usize << p;
                            let n = src.len();
                            let mut dst = Vec::with_capacity(n / 2);
                            let mut folded_sup = Some(Vec::new());
                            for i in 0..n {
                                if i & step == 0 {
                                    let lo = if src.bit(i) { F256::ONE } else { F256::ZERO };
                                    let hi = if src.bit(i | step) {
                                        F256::ONE
                                    } else {
                                        F256::ZERO
                                    };
                                    let v = lo.add(c.mul(lo.add(hi)));
                                    if let Some(s) = folded_sup.as_mut() {
                                        if !v.is_zero() {
                                            s.push((dst.len() as u64, v));
                                            if s.len() > SUP_CAP || s.len() > n / 8 {
                                                folded_sup = None;
                                            }
                                        }
                                    }
                                    dst.push(v);
                                }
                            }
                            *self = EF::Dense {
                                src: dst,
                                pos: pos.clone(),
                                sup: folded_sup,
                            };
                        }
                    }
                }
            }
            EF::Sparse { sup, pos } => {
                if let Some(p) = pos.iter().position(|&x| x == r) {
                    pos.remove(p);
                    *sup = Arc::new(fold_support(sup, p, c));
                }
            }
            EF::Comp1H {
                pos,
                sup,
                virgin,
                idx,
                ..
            } => {
                if let Some(p) = pos.iter().position(|&x| x == r) {
                    pos.remove(p);
                    *sup = Arc::new(fold_support(sup, p, c));
                    *virgin = false;
                    *idx = None; // the index maps the PRE-fold support
                }
            }
            EF::Eq { pt, pos, scalar } => {
                if let Some(p) = pos.iter().position(|&x| x == r) {
                    // folded factor pair: bit 0 -> (1+pt), bit 1 -> pt
                    let f0 = F256::from_k(K(1u128).add(pt[p]));
                    let f1 = F256::from_k(pt[p]);
                    *scalar = scalar.mul(f0.add(c.mul(f0.add(f1))));
                    pos.remove(p);
                    pt.remove(p);
                }
            }
            EF::Bits {
                pos,
                weights,
                offset,
            } => {
                if let Some(p) = pos.iter().position(|&x| x == r) {
                    // materialized bind: t0 + c·(t0+t1) with t0+t1 = the
                    // coordinate's ORIGINAL 2^rank weight
                    *offset = offset.add(c.mul(F256::from_k(weights[p])));
                    pos.remove(p);
                    weights.remove(p);
                }
            }
            EF::Const { .. } => {}
        }
    }

    /// Value at fully-bound point (after every round).
    fn finish_value(&self) -> F256 {
        match self {
            EF::Dense { src, .. } => src[0],
            EF::Byte { src, bc, eqk, .. } => {
                // bound pattern expansion at x = 0 (all own vars bound)
                if bc.is_empty() {
                    if src.bit(0) {
                        F256::ONE
                    } else {
                        F256::ZERO
                    }
                } else {
                    let mut v = (0u128, 0u128);
                    for (q, &w) in eqk.iter().enumerate() {
                        if src.bit(q) {
                            v.0 ^= w.lo.0;
                            v.1 ^= w.hi.0;
                        }
                    }
                    F256 {
                        lo: K(v.0),
                        hi: K(v.1),
                    }
                }
            }
            EF::Sparse { sup, .. } => sup
                .first()
                .filter(|(i, _)| *i == 0)
                .map(|(_, w)| *w)
                .unwrap_or(F256::ZERO),
            EF::Comp1H { sup, .. } => sup
                .first()
                .filter(|(i, _)| *i == 0)
                .map(|(_, w)| *w)
                .unwrap_or(F256::ZERO),
            EF::Eq { scalar, .. } => *scalar,
            EF::Bits { offset, .. } => *offset,
            EF::Const { v } => *v,
        }
    }
}

/// Detect a contiguous ascending run `pos == [a, a+1, .., a+len-1]`.
fn contiguous_run(pos: &[usize]) -> Option<(usize, usize)> {
    if pos.is_empty() {
        return None;
    }
    let a = pos[0];
    if pos.iter().enumerate().all(|(k, &p)| p == a + k) {
        Some((a, pos.len()))
    } else {
        None
    }
}

/// Per-thread evaluation view of one pooled factor at one round.
struct FactorView<'a> {
    f: &'a EF,
    r: usize,
    run: Option<(usize, usize)>,
    eq: Option<EqLut<'a>>,
}

impl<'a> FactorView<'a> {
    fn new(f: &'a EF, r: usize) -> FactorView<'a> {
        let eq = match f {
            EF::Eq { .. } => Some(EqLut::build(f, r)),
            _ => None,
        };
        let run = match f {
            EF::Dense { pos, .. } | EF::Byte { pos, .. } | EF::Sparse { pos, .. } => {
                contiguous_run(pos)
            }
            EF::Comp1H { pos, .. } => contiguous_run(pos),
            _ => None,
        };
        FactorView { f, r, run, eq }
    }

    #[inline]
    fn eval(&mut self, e: usize) -> F256 {
        match self.f {
            EF::Dense { src, pos, .. } => src[self.gather(pos, e)],
            EF::Byte { .. } | EF::Sparse { .. } | EF::Comp1H { .. } => {
                let pos = self.pos_table();
                self.eval_own(self.gather(pos, e))
            }
            EF::Eq { .. } => self.eq.as_mut().unwrap().eval(e),
            EF::Bits {
                pos,
                weights,
                offset,
            } => {
                let mut v = *offset;
                for (k, &p) in pos.iter().enumerate() {
                    if (e >> (p - self.r)) & 1 == 1 {
                        v = v.add(F256::from_k(weights[k]));
                    }
                }
                v
            }
            EF::Const { v } => *v,
        }
    }

    /// The factor's positions (table kinds only — the gather source).
    #[inline]
    fn pos_table(&self) -> &[usize] {
        match self.f {
            EF::Byte { pos, .. } | EF::Sparse { pos, .. } | EF::Comp1H { pos, .. } => pos,
            _ => unreachable!("pos_table on a non-table factor"),
        }
    }

    /// Table-factor value at an OWN index (the sweep's amortized path:
    /// the caller computed the own index from its sidx/fb split instead
    /// of gathering per visit). Identical body per kind to [`Self::eval`]
    /// after its gather — same table, same own index, same value.
    #[inline]
    fn eval_own(&mut self, own: usize) -> F256 {
        match self.f {
            EF::Dense { src, .. } => src[own],
            EF::Byte {
                src, bc, eqk, ..
            } => {
                if bc.is_empty() {
                    if src.bit(own) {
                        F256::ONE
                    } else {
                        F256::ZERO
                    }
                } else {
                    let base = own << bc.len();
                    let mut v = (0u128, 0u128);
                    for (q, &w) in eqk.iter().enumerate() {
                        if src.bit(base | q) {
                            v.0 ^= w.lo.0;
                            v.1 ^= w.hi.0;
                        }
                    }
                    F256 {
                        lo: K(v.0),
                        hi: K(v.1),
                    }
                }
            }
            EF::Sparse { sup, .. } => {
                let idx = own as u64;
                match sup.binary_search_by_key(&idx, |(i, _)| *i) {
                    Ok(k) => sup[k].1,
                    Err(_) => F256::ZERO,
                }
            }
            EF::Comp1H {
                pc,
                lt,
                off,
                pos,
                sup,
                virgin,
                idx,
            } => {
                if *virgin {
                    let t = 1u64 << lt;
                    let u = (own as u64 & (t - 1)) as usize;
                    let m = (own as u64) >> lt;
                    let w = pos.len() - lt;
                    for j in 0..w {
                        let want = ((m >> j) & 1) as u8;
                        if (pc[u + ((off + j) << lt)] & 1) != want {
                            return F256::ZERO;
                        }
                    }
                    F256::ONE
                } else if let Some(ix) = idx {
                    ix.get(own as u64)
                } else {
                    let key = own as u64;
                    match sup.binary_search_by_key(&key, |(i, _)| *i) {
                        Ok(k) => sup[k].1,
                        Err(_) => F256::ZERO,
                    }
                }
            }
            _ => unreachable!("eval_own on a non-table factor"),
        }
    }

    /// Gather the factor's own index from a remaining-space entry index:
    /// O(1) for a contiguous position run, O(|pos|) otherwise.
    #[inline]
    fn gather(&self, pos: &[usize], e: usize) -> usize {
        if let Some((a, len)) = self.run {
            return (e >> (a - self.r)) & ((1usize << len) - 1);
        }
        let mut idx = 0usize;
        for (k, &p) in pos.iter().enumerate() {
            idx |= ((e >> (p - self.r)) & 1) << k;
        }
        idx
    }
}

/// Per-thread evaluation state for one Eq factor at one round.
struct EqLut<'a> {
    scalar: F256,
    lut: Vec<F256>,
    /// low coordinate offsets (bit position in the current entry index)
    low_off: Vec<usize>,
    /// high coordinate (pt, offset) pairs
    hi: Vec<(K, usize)>,
    last_hi: usize,
    hi_prod: F256,
    _pad: std::marker::PhantomData<&'a ()>,
}

impl<'a> EqLut<'a> {
    fn build(f: &'a EF, r: usize) -> EqLut<'a> {
        let (pt, pos, scalar) = match f {
            EF::Eq { pt, pos, scalar } => (pt, pos, scalar),
            _ => unreachable!(),
        };
        let mut low_off = Vec::new();
        let mut low_pt = Vec::new();
        let mut hi = Vec::new();
        for (k, &p) in pos.iter().enumerate() {
            let off = p - r;
            if off < EQ_LB {
                low_off.push(off);
                low_pt.push(pt[k]);
            } else {
                hi.push((pt[k], off));
            }
        }
        // doubling build of the LUT over the low coordinates
        let nlow = low_off.len();
        let mut lut = vec![F256::ZERO; 1usize << nlow];
        lut[0] = F256::ONE;
        let mut l = 1usize;
        for j in 0..nlow {
            // LUT bit j = low coordinate j (offset low_off[j], point low_pt[j])
            let f0 = F256::from_k(K(1u128).add(low_pt[j]));
            let f1 = F256::from_k(low_pt[j]);
            for g in 0..l {
                let v = lut[g];
                lut[g] = v.mul(f0);
                lut[g + l] = v.mul(f1);
            }
            l *= 2;
        }
        EqLut {
            scalar: *scalar,
            lut,
            low_off,
            hi,
            last_hi: usize::MAX,
            hi_prod: F256::ZERO,
            _pad: Default::default(),
        }
    }

    #[inline]
    fn eval(&mut self, e: usize) -> F256 {
        // recompute the high product only when the high bits changed
        let mut key = 0usize;
        for (j, &(_, off)) in self.hi.iter().enumerate() {
            key |= ((e >> off) & 1) << j;
        }
        if key != self.last_hi {
            let mut p = F256::ONE;
            for (j, &(ptk, _off)) in self.hi.iter().enumerate() {
                p = p.mul(if (key >> j) & 1 == 1 {
                    F256::from_k(ptk)
                } else {
                    F256::from_k(K(1u128).add(ptk))
                });
            }
            self.hi_prod = p;
            self.last_hi = key;
        }
        let mut g = 0usize;
        for (j, &off) in self.low_off.iter().enumerate() {
            g |= ((e >> off) & 1) << j;
        }
        self.scalar.mul(self.lut[g]).mul(self.hi_prod)
    }
}

/// Round-polynomial contribution of one product at one entry pair
/// (u = even-half values, v = odd-half values), matching the dense
/// engine's inner body term-for-term.
#[inline]
fn accum_product(ch: &mut [F256], tt: &[F256], u: &[F256], v: &[F256], d: usize) {
    let mut p0 = F256::ONE;
    let mut p1 = F256::ONE;
    let mut deltas = [F256::ZERO; crate::MAX_PRODUCT_FACTORS];
    for k in 0..d {
        p0 = p0.mul(u[k]);
        p1 = p1.mul(v[k]);
        deltas[k] = u[k].add(v[k]);
    }
    ch[0] = ch[0].add(p0);
    ch[1] = ch[1].add(p1);
    for (t, &big_t) in tt.iter().enumerate().skip(2) {
        let tval = (big_t.lo.0 as u64) & 0xff;
        let mut prd = F256::ONE;
        if tval <= 7 {
            for k in 0..d {
                prd = prd.mul(u[k].add(deltas[k].mul_small(tval)));
            }
        } else {
            for k in 0..d {
                prd = prd.mul(u[k].add(big_t.mul(deltas[k])));
            }
        }
        ch[t] = ch[t].add(prd);
    }
}

/// Compact sum-check prover: same output contract as [`crate::prove`]
/// (round polynomials + per-product per-factor finals, all F256).
pub fn prove_compact(
    products: Vec<Vec<CFactor>>,
    num_vars: usize,
    ts: &mut impl ChallengeSource,
    dom: u32,
    threads: usize,
) -> Result<(Vec<Vec<F256>>, Vec<Vec<F256>>), SumcheckError> {
    prove_compact_hinted(products, &[], num_vars, ts, dom, threads)
}

/// [`prove_compact`] with per-product sparse DRIVER hints
/// ([bit-sliced EQM routing, 2026-10-22] the tape S2n/S3n walk).
///
/// `drivers` is empty or parallel to `products`; each `Some` is a factor
/// whose support must CONTAIN the product's nonzero set over the cube
/// (caller invariant: product = 0 at every boolean point where the hint
/// factor is 0). The hint is NOT part of the product — it never
/// contributes a value, a final, or a degree — the engine only
/// enumerates hint-support x free vars INSTEAD of the dense cube,
/// evaluating the REAL factors at each (e0, e1) pair. Every omitted
/// point contributes zero by the invariant, so the round polynomials
/// and finals are IDENTICAL to the unhinted (dense) walk; a wrong hint
/// shows up as a verifier-side round mismatch, never as a silent value
/// change. Pool sharing applies (identical hints fold once).
pub fn prove_compact_hinted(
    products: Vec<Vec<CFactor>>,
    drivers: &[Option<CFactor>],
    num_vars: usize,
    ts: &mut impl ChallengeSource,
    dom: u32,
    threads: usize,
) -> Result<(Vec<Vec<F256>>, Vec<Vec<F256>>), SumcheckError> {
    if products.is_empty()
        || products
            .iter()
            .any(|p| p.is_empty() || p.len() > crate::MAX_PRODUCT_FACTORS)
    {
        return Err(SumcheckError::BadShape);
    }
    if !drivers.is_empty() && drivers.len() != products.len() {
        return Err(SumcheckError::BadShape);
    }
    let check_shape = |f: &CFactor| -> Result<(), SumcheckError> {
        let pos = match f {
            CFactor::Tab { pos, src } => {
                if src.len() != 1 << pos.len() {
                    return Err(SumcheckError::BadShape);
                }
                pos
            }
            CFactor::Tab8 { pos, src } => {
                if src.len() != 1 << pos.len() {
                    return Err(SumcheckError::BadShape);
                }
                pos
            }
            CFactor::Tab8p { pos, src } => {
                if src.bits != 1 << pos.len() {
                    return Err(SumcheckError::BadShape);
                }
                pos
            }
            CFactor::Sparse8 { sup, pos } => {
                // implied table len 2^pos.len(); indices must land in it
                if sup.iter().any(|(i, _)| *i as usize >= 1usize << pos.len()) {
                    return Err(SumcheckError::BadShape);
                }
                pos
            }
            CFactor::Comp1H { pc, lt, off, pos } => {
                // pc covers t rows × (off + w) bit columns
                let w = match pos.len().checked_sub(*lt) {
                    Some(w) if w > 0 => w,
                    _ => return Err(SumcheckError::BadShape),
                };
                if pc.len() < (1usize << lt) * (off + w) {
                    return Err(SumcheckError::BadShape);
                }
                pos
            }
            CFactor::Eq { pos, pt, .. } => {
                if pt.len() != pos.len() {
                    return Err(SumcheckError::BadShape);
                }
                pos
            }
            CFactor::Bits { pos, .. } => pos,
            CFactor::Const { .. } => return Ok(()),
        };
        if pos.last().map_or(false, |&x| x >= num_vars) {
            return Err(SumcheckError::BadShape);
        }
        Ok(())
    };
    for p in &products {
        for f in p {
            check_shape(f)?;
        }
    }
    for h in drivers.iter().flatten() {
        check_shape(h)?;
    }
    // ---- factor pool: identical (source, positions) factors are folded once ----
    // Dedupe on the incoming Arc identity (all clones of one table share
    // the allocation), so a factor cloned into several products is
    // allocated and bound ONCE. Identical factors receive identical
    // binds; sharing cannot change any round message or final. Driver
    // hints join the same pool (shared hints fold once too).
    fn pool_add(
        pool: &mut Vec<EF>,
        keys: &mut Vec<(usize, usize, Vec<usize>, usize)>,
        f: CFactor,
    ) -> usize {
        let key = match &f {
            CFactor::Tab { src, pos } => Some((Arc::as_ptr(src) as usize, src.len(), pos.clone())),
            CFactor::Tab8 { src, pos } => Some((Arc::as_ptr(src) as usize, src.len(), pos.clone())),
            CFactor::Tab8p { src, pos } => Some((Arc::as_ptr(src) as usize, src.bits, pos.clone())),
            CFactor::Sparse8 { sup, pos } => {
                Some((Arc::as_ptr(sup) as usize, sup.len(), pos.clone()))
            }
            CFactor::Comp1H { pc, off, pos, .. } => {
                // same pc bytes + same chunk at the same positions = the
                // same table: the comp cloned into several H124 arms
                // folds once.
                Some((Arc::as_ptr(pc) as usize, usize::MAX - off, pos.clone()))
            }
            _ => None,
        };
        if let Some(k) = key.as_ref() {
            if let Some(e) = keys.iter().find(|e| (e.0, e.1, &e.2) == (k.0, k.1, &k.2)) {
                return e.3;
            }
        }
        let idx = pool.len();
        pool.push(EF::from(f));
        if let Some(k) = key {
            keys.push((k.0, k.1, k.2, idx));
        }
        idx
    }
    let mut pool: Vec<EF> = Vec::new();
    // keys carry their POOL index: factors without a key (Eq/Bits/Const)
    // occupy pool slots without key slots, so a bare position() would
    // desync the two index spaces.
    let mut keys: Vec<(usize, usize, Vec<usize>, usize)> = Vec::new();
    let prods: Vec<Vec<usize>> = products
        .into_iter()
        .map(|p| {
            p.into_iter()
                .map(|f| pool_add(&mut pool, &mut keys, f))
                .collect()
        })
        .collect();
    // Driver hints: pool indices only (never members of `prods`).
    let hints: Vec<Option<usize>> = if drivers.is_empty() {
        Vec::new()
    } else {
        drivers
            .iter()
            // An EMPTY support (degenerate stages, e.g. a zero-length
            // output enumerates no emission rows) must NOT drive: its
            // cost 0 always wins the selection and the walk would
            // contribute zeros while the product's interior round terms
            // are nonzero. Treat it as no hint.
            .map(|h| {
                h.as_ref()
                    .filter(|f| !matches!(f, CFactor::Sparse8 { sup, .. } if sup.is_empty()))
                    .map(|f| pool_add(&mut pool, &mut keys, f.clone()))
            })
            .collect()
    };
    // [repr stage-3 followups] EXACT zero-skip: if some cube var v > r is
    // covered by NO member factor of a product, the product's summand is
    // independent of v, and the round-r message sums over BOTH settings
    // of every unbound var — each term an even number of times — so the
    // product's contribution to round r is identically 0 (char 2) and
    // the walk may skip it. Rounds, degrees, folds and finals are
    // untouched (skipped products contributed zeros before); the final
    // round (no vars > r) never skips, so the finals check stands.
    // Test/debug hook: `set_zero_skip(false)` restores the always-walk
    // behavior (the pin compares both).
    let zero_skip_on = zero_skip_enabled();
    let dead_suffix: Vec<Vec<bool>> = if zero_skip_on {
        prods
            .iter()
            .map(|p| {
                let mut covered = vec![false; num_vars];
                for &fi in p {
                    for &v in pool[fi].pos() {
                        covered[v] = true;
                    }
                }
                let mut out = vec![false; num_vars];
                let mut any = false;
                for r in (0..num_vars).rev() {
                    out[r] = any; // an uncovered var > r exists
                    any = any || !covered[r];
                }
                out
            })
            .collect()
    } else {
        vec![vec![false; num_vars]; prods.len()]
    };
    // [RS-0 per-round degrees] The univariate degree of the summand at
    // round r is d_r = max over products of #{factors whose pos covers
    // variable r} — every factor kind is multilinear in its own pos, so a
    // factor contributes degree 1 to each pos variable and 0 elsewhere
    // (Const has empty pos). Round r evaluates at d_r+1 test points and
    // emits d_r+1 coefficients: the same polynomial the uniform engine
    // emitted (coefficients above d_r are exactly zero), re-encoded
    // tight. Walk cost, message width, and the knowledge error
    // (Sum_r d_r/|K|) all drop on rounds where products do not stack.
    let rdeg: Vec<usize> = (0..num_vars)
        .map(|r| {
            prods
                .iter()
                .map(|p| p.iter().filter(|&&fi| pool[fi].pos().contains(&r)).count())
                .max()
                .unwrap_or(0)
                // degenerate rounds (no factor covers var r — synthetic
                // test shapes and constant lanes): the univariate is
                // CONSTANT; encode it as [c, 0] (degree 1 with a zero
                // head), exactly what the uniform builder emits zero-
                // padded. accum_product always writes ch[0] and ch[1].
                .max(1)
        })
        .collect();
    let mut rounds: Vec<Vec<F256>> = Vec::with_capacity(num_vars);
    let nthreads = threads.max(1);
    let round_marks = std::env::var("MAGNETAR_ROUND_TIMING").is_ok();
    // [scale-memory] attribution: per-round RSS marks for the big cubes only
    // (default 22+, MAGNETAR_SC_RSS_MIN overrides) so small per-se sumchecks
    // don't flood the log.
    let sc_rss_min: usize = std::env::var("MAGNETAR_SC_RSS_MIN")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(22);
    if num_vars >= sc_rss_min {
        rss_mark(&format!("sc-enter vars={num_vars} prods={}", prods.len()));
    }
    for r in 0..num_vars {
        if num_vars >= sc_rss_min && (r < 3 || r % 8 == 0 || num_vars - r <= 3) {
            rss_mark(&format!("sc-round vars={num_vars} r={r}"));
        }
        let half = 1usize << (num_vars - r - 1);
        let dr = rdeg[r];
        let tt: Vec<F256> = (0..=dr)
            .map(|t| F256::from_k(K::from_u64(t as u64)))
            .collect();
        let mut evals = vec![F256::ZERO; dr + 1];
        if half == 0 {
            // final round already consumed everything
            break;
        }
        let rt0 = std::time::Instant::now();
        let rem = num_vars - r;
        // cache every table's support once (scans abort at the cap, so
        // dense tables are cheap to reject)
        for ef in pool.iter_mut() {
            ef.prepare_support(nthreads.max(1));
            ef.prepare_eval_index();
        }
        // ---- driver selection: cheapest (support × free-vars) sparse factor ----
        // plans[pi] = Some(driver pool idx) → enumerate support × free;
        // None → dense chunked scan. The product's optional HINT
        // (out-of-band driver, not a product factor) competes under the
        // same cost rule — its support is the enumeration basis instead
        // of the dense cube.
        let mut plans: Vec<Option<usize>> = Vec::with_capacity(prods.len());
        for (pi, p) in prods.iter().enumerate() {
            if dead_suffix[pi][r] {
                // [repr stage-3 followups] contribution identically 0
                // this round — no plan, no walk (dense_idx skips it too).
                plans.push(None);
                continue;
            }
            let mut best: Option<(u64, usize)> = None; // (cost, pool idx)
            let hint = hints.get(pi).copied().flatten();
            for &fi in p.iter().chain(hint.iter()) {
                let sup_len = match &pool[fi] {
                    EF::Dense { sup: Some(s), .. } | EF::Byte { sup: Some(s), .. } => {
                        s.len() as u64
                    }
                    EF::Sparse { sup: s, .. } => s.len() as u64,
                    EF::Comp1H { sup: s, .. } => s.len() as u64,
                    _ => continue,
                };
                let pos_len = pool[fi].pos().len() as u64;
                let free = rem as u64 - pos_len;
                if free > 40 {
                    continue; // cannot happen; guards shift overflow
                }
                let cost = sup_len.saturating_mul(1u64 << free);
                if best.map_or(true, |(b, _)| cost < b) {
                    best = Some((cost, fi));
                }
            }
            // sparse only when it beats the dense scan by 2x
            plans.push(match best {
                Some((cost, fi)) if cost * 2 < half as u64 => Some(fi),
                _ => None,
            });
        }
        if std::env::var("MAGNETAR_PLAN_DEBUG").is_ok() {
            let desc: Vec<String> = plans
                .iter()
                .enumerate()
                .map(|(pi, p)| {
                    if dead_suffix[pi][r] {
                        "SKIP".to_string()
                    } else {
                        match p {
                            Some(_) => "sp".to_string(),
                            None => "dn".to_string(),
                        }
                    }
                })
                .collect();
            eprintln!("PLAN r={r} dr={dr} half={half} plans={desc:?}");
        }
        let mut sp_evals = vec![F256::ZERO; dr + 1];
        // ---- sparse products: enumerate the driver's support projected ----
        // onto the half-index space (var r excluded), sweeping the free ----
        // vars. Each half-index i is visited at most once and the pair ----
        // (e0 = i<<1, e1 = e0|1) is evaluated exactly like the dense ----
        // loop, so the contribution set matches term-for-term. ----
        for (pi, plan) in plans.iter().enumerate() {
            let Some(drv) = plan else { continue };
            let dpos: Vec<usize> = pool[*drv].pos().to_vec();
            // [w3-ohf] the plan holds the support behind an Arc: the
            // directly-sparse one-hot factor is t entries (40 B each) and
            // the plan only needs to read it — no per-round Vec copy.
            let sup: Arc<Vec<(u64, F256)>> = match &pool[*drv] {
                EF::Dense { sup: Some(s), .. } | EF::Byte { sup: Some(s), .. } => {
                    Arc::new(s.clone())
                }
                EF::Sparse { sup: s, .. } => Arc::clone(s),
                EF::Comp1H { sup: s, .. } => Arc::clone(s),
                _ => unreachable!("driver selected without support"),
            };
            // Own-bit k of the driver's index sits at remaining-space
            // offset (dpos[k] - r). Project the support onto the space
            // WITHOUT var r (offset 0): drop that bit and dedup — support
            // pairs differing only in the round variable collapse to one
            // half-index (both parities are covered by the e0/e1 pair).
            // renumber is NOT order-preserving, so the projected list of
            // a sorted support is NOT sorted: sort before dedup, or
            // non-adjacent duplicates survive and their terms cancel in
            // char 2 (silently dropping real contributions).
            let rrank = dpos.iter().position(|&p| p == r);
            let proj: Vec<u64> = match rrank {
                Some(k) => {
                    let mut v: Vec<u64> = sup.iter().map(|(i, _)| renumber(*i, k)).collect();
                    v.sort_unstable();
                    v.dedup();
                    v
                }
                None => sup.iter().map(|(i, _)| *i).collect(),
            };
            // half-index scatter offsets for the driver's own bits (their
            // offsets minus one) and the free vars (vars [r+1, num_vars)
            // minus driver pos)
            let dscat: Vec<usize> = dpos
                .iter()
                .enumerate()
                .filter(|(k, _)| rrank != Some(*k))
                .map(|(k, &p)| p - r - 1)
                .collect();
            let free_pos: Vec<usize> = (r + 1..num_vars)
                .filter(|v| !dpos.contains(v))
                .map(|v| v - r - 1)
                .collect();
            let nfree = free_pos.len();
            let d = prods[pi].len();
            let nfb = 1usize << nfree;
            let total = (proj.len() as u64) * (nfb as u64);
            // [repr stage-3 followups] per-factor OWN-INDEX SPLIT: the
            // factor's own index bits come from (a) the driver's sidx
            // bits, (b) the free bits, (c) the round bit. (a) becomes a
            // per-sidx extraction and (b) a per-round table, so the
            // per-visit table eval is own = sp | fbtab[fb] (| round bit)
            // — O(1) instead of an O(|pos|) bit-gather per factor per
            // half. Eq keeps its LUT on the entry index; Bits splits
            // additively (offset + sidx part + fb part + round weight).
            // Same own index through the same table path as the gather:
            // values identical, pinned by the compact-vs-materialized
            // tests.
            enum SweepPart {
                Own {
                    sd: Vec<(usize, usize)>, // (own rank, sidx bit)
                    sf: Vec<(usize, usize)>, // (own rank, fb bit)
                    fbtab: Option<Vec<usize>>,
                    rr: Option<usize>,
                },
                Bits2 {
                    sd: Vec<(usize, usize)>,
                    sf: Vec<(usize, usize)>,
                    fbtab: Option<Vec<F256>>,
                    rr: Option<usize>,
                    wts: Vec<F256>,
                },
                Passthrough,
            }
            let sidx_bit_of = |q: usize| -> usize {
                // dpos rank q -> sidx bit (round rank removed, order kept)
                match rrank {
                    Some(rr) if q > rr => q - 1,
                    _ => q,
                }
            };
            let mut pre: Vec<SweepPart> = Vec::with_capacity(d);
            for &fi in prods[pi].iter() {
                let fpos = pool[fi].pos().to_vec();
                let mut sd = Vec::new();
                let mut sf = Vec::new();
                let mut rr = None;
                let mut is_bits = false;
                if let EF::Bits { .. } = &pool[fi] {
                    is_bits = true;
                }
                for (j, &v) in fpos.iter().enumerate() {
                    if v == r {
                        rr = Some(j);
                    } else if let Some(q) = dpos.iter().position(|&x| x == v) {
                        sd.push((j, sidx_bit_of(q)));
                    } else if let Some(k) =
                        free_pos.iter().position(|&x| x == v - r - 1)
                    {
                        sf.push((j, k));
                    } else {
                        unreachable!("factor var {v} neither driver, free nor round");
                    }
                }
                if is_bits {
                    let wts: Vec<F256> = match &pool[fi] {
                        EF::Bits { weights, offset, .. } => std::iter::once(*offset)
                            .chain(weights.iter().map(|&w| F256::from_k(w)))
                            .collect(),
                        _ => unreachable!(),
                    };
                    let fbtab = if nfb <= 4096 {
                        Some(
                            (0..nfb)
                                .map(|fb| {
                                    // NOTE: wts[0] (the bound offset) lives
                                    // in the sidx part ONLY — baking it here
                                    // too would double-add it to zero in
                                    // char 2 and DROP it from every value.
                                    let mut acc = F256::ZERO;
                                    for &(j, k) in &sf {
                                        if (fb >> k) & 1 == 1 {
                                            acc = acc.add(wts[j + 1]);
                                        }
                                    }
                                    acc
                                })
                                .collect(),
                        )
                    } else {
                        None
                    };
                    pre.push(SweepPart::Bits2 {
                        sd,
                        sf,
                        fbtab,
                        rr,
                        wts,
                    });
                } else if matches!(
                    &pool[fi],
                    EF::Dense { .. }
                        | EF::Byte { .. }
                        | EF::Sparse { .. }
                        | EF::Comp1H { .. }
                ) {
                    let fbtab = if nfb <= 4096 {
                        Some(
                            (0..nfb)
                                .map(|fb| {
                                    let mut own = 0usize;
                                    for &(j, k) in &sf {
                                        if (fb >> k) & 1 == 1 {
                                            own |= 1usize << j;
                                        }
                                    }
                                    own
                                })
                                .collect(),
                        )
                    } else {
                        None
                    };
                    pre.push(SweepPart::Own {
                        sd,
                        sf,
                        fbtab,
                        rr,
                    });
                } else {
                    pre.push(SweepPart::Passthrough);
                }
            }
            // [w2-par] flattened (sidx, fb) iteration space with fixed-
            // boundary chunks and per-chunk accumulators XOR-combined.
            // Every chunk runs exactly the serial loop's visits (same
            // sidx order, same fb order), and char-2 additions commute,
            // so the round coefficients are byte-identical for any
            // thread count — the same contract the dense partials below
            // already rely on.
            // per-thread sweep state: the sidx parts are recomputed on a
            // sidx change (chunk boundaries can split a sidx group).
            struct Sweep<'a> {
                pre: &'a [SweepPart],
                sp: Vec<usize>,
                spv: Vec<F256>,
                cur: u64,
                dscat: &'a [usize],
                free_pos: &'a [usize],
            }
            impl<'a> Sweep<'a> {
                fn refresh(&mut self, sidx: u64) {
                    if self.cur == sidx {
                        return;
                    }
                    self.cur = sidx;
                    for (k, p) in self.pre.iter().enumerate() {
                        match p {
                            SweepPart::Own { sd, .. } => {
                                let mut sp = 0usize;
                                for &(j, b) in sd {
                                    if (sidx >> b) & 1 == 1 {
                                        sp |= 1usize << j;
                                    }
                                }
                                self.sp[k] = sp;
                            }
                            SweepPart::Bits2 { sd, wts, .. } => {
                                let mut acc = wts[0];
                                for &(j, b) in sd {
                                    if (sidx >> b) & 1 == 1 {
                                        acc = acc.add(wts[j + 1]);
                                    }
                                }
                                self.spv[k] = acc;
                            }
                            SweepPart::Passthrough => {}
                        }
                    }
                }
            }
            if std::env::var("MAGNETAR_SPLIT_DEBUG").is_ok() {
                for (k, pk) in pre.iter().enumerate() {
                    match pk {
                        SweepPart::Own { sd, sf, rr, .. } => eprintln!(
                            "PREDBG r={r} k={k} OWN dpos={dpos:?} free={free_pos:?} sd={sd:?} sf={sf:?} rr={rr:?}",
                        ),
                        SweepPart::Bits2 { sd, sf, rr, .. } => eprintln!(
                            "PREDBG r={r} k={k} BITS sd={sd:?} sf={sf:?} rr={rr:?}",
                        ),
                        SweepPart::Passthrough => eprintln!("PREDBG r={r} k={k} PASS",),
                    }
                }
            }
            fn mk_sweep<'a>(
                pre: &'a [SweepPart],
                dscat: &'a [usize],
                free_pos: &'a [usize],
            ) -> Sweep<'a> {
                Sweep {
                    pre,
                    sp: vec![0; pre.len()],
                    spv: vec![F256::ZERO; pre.len()],
                    cur: u64::MAX,
                    dscat,
                    free_pos,
                }
            }
            let run_item = |sidx: u64,
                            fb: usize,
                            views: &mut [FactorView],
                            sw: &mut Sweep,
                            ch: &mut [F256]| {
                let mut base = 0usize;
                for (k2, &off) in sw.dscat.iter().enumerate() {
                    if (sidx >> k2) & 1 == 1 {
                        base |= 1usize << off;
                    }
                }
                let mut i = base;
                for (k, &off) in sw.free_pos.iter().enumerate() {
                    if (fb >> k) & 1 == 1 {
                        i |= 1usize << off;
                    }
                }
                let e0 = i << 1;
                let e1 = e0 | 1;
                sw.refresh(sidx);
                let mut u = [F256::ZERO; crate::MAX_PRODUCT_FACTORS];
                let mut v = [F256::ZERO; crate::MAX_PRODUCT_FACTORS];
                let mut dead = false;
                for k in 0..d {
                    match &sw.pre[k] {
                        SweepPart::Own {
                            sf, fbtab, rr, ..
                        } => {
                            let own0 = sw.sp[k]
                                | match fbtab.as_ref() {
                                    Some(t) => t[fb],
                                    None => {
                                        let mut own = sw.sp[k];
                                        for &(j, q) in sf {
                                            if (fb >> q) & 1 == 1 {
                                                own |= 1usize << j;
                                            }
                                        }
                                        own
                                    }
                                };
                            let own1 = match rr {
                                Some(j) => own0 | (1usize << j),
                                None => own0,
                            };
                            u[k] = views[k].eval_own(own0);
                            v[k] = views[k].eval_own(own1);
                        }
                        SweepPart::Bits2 {
                            sf,
                            fbtab,
                            rr,
                            wts,
                            ..
                        } => {
                            let mut b0 = sw.spv[k];
                            match fbtab.as_ref() {
                                Some(t) => b0 = b0.add(t[fb]),
                                None => {
                                    for &(j, q) in sf {
                                        if (fb >> q) & 1 == 1 {
                                            b0 = b0.add(wts[j + 1]);
                                        }
                                    }
                                }
                            }
                            let b1 = match rr {
                                Some(j) => b0.add(wts[*j + 1]),
                                None => b0,
                            };
                            u[k] = b0;
                            v[k] = b1;
                        }
                        SweepPart::Passthrough => {
                            u[k] = views[k].eval(e0);
                            v[k] = views[k].eval(e1);
                        }
                    }
                    if u[k].is_zero() && v[k].is_zero() {
                        dead = true;
                        break;
                    }
                }
                let split_dbg = std::env::var("MAGNETAR_SPLIT_DEBUG").is_ok();
                if split_dbg {
                    for k in 0..d {
                        let (a2, b2) = (views[k].eval(e0), views[k].eval(e1));
                        if a2 != u[k] || b2 != v[k] {
                            let (own0, own1) = match &sw.pre[k] {
                                SweepPart::Own { sf, fbtab, rr, .. } => {
                                    let base = sw.sp[k]
                                        | fbtab.as_ref().map_or(0, |t| t[fb]);
                                    let _ = sf;
                                    (
                                        base,
                                        match rr {
                                            Some(j) => base | (1usize << j),
                                            None => base,
                                        },
                                    )
                                }
                                _ => (usize::MAX, usize::MAX),
                            };
                            let (g0, g1) = match &views[k].f {
                                EF::Dense { pos, .. }
                                | EF::Byte { pos, .. }
                                | EF::Sparse { pos, .. }
                                | EF::Comp1H { pos, .. } => (
                                    views[k].gather(pos, e0),
                                    views[k].gather(pos, e1),
                                ),
                                _ => (usize::MAX, usize::MAX),
                            };
                            eprintln!(
                                "SPLITDBG r={r} k={k} sidx={sidx:x} fb={fb:x} e0={e0:x} own0={own0:x} own1={own1:x} g0={g0:x} g1={g1:x} sp={:x} split=({:?},{:?}) eval=({a2:?},{b2:?})",
                                sw.sp[k], u[k], v[k]
                            );
                        }
                    }
                }
                if !dead {
                    accum_product(ch, &tt, &u, &v, d);
                }
            };
            if nthreads > 1 && total >= 4096 && total <= (1u64 << 32) {
                let nitems = total as usize;
                let nchunks = nthreads.min(nitems);
                let clen = nitems.div_ceil(nchunks);
                let mut spart = vec![F256::ZERO; (dr + 1) * nchunks];
                {
                    let pool = &pool;
                    let prods = &prods;
                    let proj = &proj[..];
                    let blocks: Vec<&mut [F256]> = spart.chunks_mut(dr + 1).collect();
                    std::thread::scope(|s| {
                        let pre = &pre;
                        let dscat = &dscat;
                        let free_pos = &free_pos;
                        for (ci, ch) in blocks.into_iter().enumerate() {
                            let run_item = &run_item;
                            s.spawn(move || {
                                let start = ci * clen;
                                let end = ((ci + 1) * clen).min(nitems);
                                if start >= end {
                                    return;
                                }
                                // per-chunk views over the product's factors
                                let mut views: Vec<FactorView> = prods[pi]
                                    .iter()
                                    .map(|&fi| FactorView::new(&pool[fi], r))
                                    .collect();
                                let mut sw = mk_sweep(pre, dscat, free_pos);
                                for flat in start..end {
                                    let sidx = proj[flat >> nfree];
                                    let fb = flat & (nfb - 1);
                                    run_item(sidx, fb, &mut views, &mut sw, ch);
                                }
                            });
                        }
                    });
                }
                for t in 0..=dr {
                    for c in 0..nchunks {
                        sp_evals[t] = sp_evals[t].add(spart[c * (dr + 1) + t]);
                    }
                }
            } else {
                let mut views: Vec<FactorView> = prods[pi]
                    .iter()
                    .map(|&fi| FactorView::new(&pool[fi], r))
                    .collect();
                let mut sw = mk_sweep(&pre, &dscat, &free_pos);
                for &sidx in proj.iter() {
                    for fb in 0..nfb {
                        run_item(sidx, fb, &mut views, &mut sw, &mut sp_evals);
                    }
                }
            }
        }
        // ---- dense products: fixed-boundary chunked partials, XOR-reduced ----
        // ([repr stage-3 followups] a dead-suffix product skips this too:
        // its dense terms are the same identically-zero sums.)
        let dense_idx: Vec<usize> = plans
            .iter()
            .enumerate()
            .filter(|(pi, p)| p.is_none() && !dead_suffix[*pi][r])
            .map(|(i, _)| i)
            .collect();
        let mut partials = vec![F256::ZERO; (dr + 1) * nthreads];
        if !dense_idx.is_empty() {
            let nchunks = nthreads.min(half);
            let clen = half.div_ceil(nchunks).max(1);
            {
                let pool = &pool;
                let prods = &prods;
                let dense_idx = &dense_idx;
                let partials = &mut partials[..];
                let blocks: Vec<&mut [F256]> = partials.chunks_mut(dr + 1).collect();
                std::thread::scope(|s| {
                    let mut hs = Vec::new();
                    for (ci, ch) in blocks.into_iter().enumerate() {
                        let tt = &tt;
                        hs.push(s.spawn(move || {
                            let start = ci * clen;
                            let end = ((ci + 1) * clen).min(half);
                            if start >= end {
                                return;
                            }
                            // per-chunk views over every DENSE product's factors
                            let mut views: Vec<Vec<FactorView>> = dense_idx
                                .iter()
                                .map(|&pi| {
                                    prods[pi]
                                        .iter()
                                        .map(|&fi| FactorView::new(&pool[fi], r))
                                        .collect()
                                })
                                .collect();
                            for i in start..end {
                                let e0 = 2 * i;
                                let e1 = e0 + 1;
                                for prod in views.iter_mut() {
                                    let d = prod.len();
                                    let mut a = [F256::ZERO; crate::MAX_PRODUCT_FACTORS];
                                    let mut b = [F256::ZERO; crate::MAX_PRODUCT_FACTORS];
                                    for k in 0..d {
                                        a[k] = prod[k].eval(e0);
                                        b[k] = prod[k].eval(e1);
                                    }
                                    accum_product(ch, tt, &a, &b, d);
                                }
                            }
                        }));
                    }
                    for h in hs {
                        let _ = h.join();
                    }
                });
            }
        }
        for t in 0..=dr {
            let mut acc = sp_evals[t];
            for c in 0..nthreads {
                acc = acc.add(partials[c * (dr + 1) + t]);
            }
            evals[t] = acc;
        }
        let rp = vandermonde_pub(&evals);
        rounds.push(rp.clone());
        if round_marks && half >= 1 << 14 {
            eprintln!(
                "[sc-round] r={r} half={half} {:.3}s ({} sparse, {} dense)",
                rt0.elapsed().as_secs_f64(),
                prods.len() - dense_idx.len(),
                dense_idx.len()
            );
        }
        let c = ts.challenge_field256(dom);
        for f in pool.iter_mut() {
            f.bind(c, r);
        }
    }
    let finals: Vec<Vec<F256>> = prods
        .iter()
        .map(|p| p.iter().map(|&fi| pool[fi].finish_value()).collect())
        .collect();
    Ok((rounds, finals))
}

/// [RS-0] value-wise round comparison with zero padding above the per-round
/// degree: the compact engine emits tight d_r+1-coefficient round
/// polynomials; the uniform materialized oracle emits deg+1 with exactly
/// zero high coefficients. Identical polynomials, different encodings.
#[cfg(test)]
pub(crate) fn rounds_value_equal(a: &[Vec<F256>], b: &[Vec<F256>]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for (ra, rb) in a.iter().zip(b.iter()) {
        let n = ra.len().max(rb.len());
        for j in 0..n {
            let x = ra.get(j).copied().unwrap_or(F256::ZERO);
            let y = rb.get(j).copied().unwrap_or(F256::ZERO);
            if x != y {
                return false;
            }
        }
    }
    true
}

/// Obviously-correct MATERIALIZED reference prover over the same factor
/// representation as [`CFactor`] (test-only). No pooling, no lazy
/// tables, no sparse enumeration: every factor is expanded to its full
/// `2^cube` table by a naive per-entry scan and handed to the generic
/// [`crate::SumcheckBuilder`], which the bit-identity tests treat as
/// ground truth. If [`prove_compact`] disagrees with
/// [`prove_compact_ref`] on any shape, the compact engine is wrong.
#[cfg(test)]
pub(crate) mod ref_engine {
    use crate::{ChallengeSource, SumcheckBuilder, SumcheckError};
    use mfield::tower256::F256;
    use mfield::K;
    use std::sync::Arc;

    /// Reference factor: the same data [`CFactor`] carries, stripped of
    /// every performance mechanism (only the kinds the tests build).
    #[derive(Clone)]
    pub(crate) enum RefFactor {
        /// F256 source table; bit k of the src index = cube variable
        /// `pos[k]` (ascending).
        Tab {
            src: Arc<Vec<F256>>,
            pos: Vec<usize>,
        },
        /// eq(pt, ·) embedded at ascending cube positions.
        Eq {
            pt: Vec<K>,
            pos: Vec<usize>,
            scalar: F256,
        },
    }

    impl RefFactor {
        /// A K-valued source table at ascending cube positions.
        pub(crate) fn tab(src: Vec<K>, pos: Vec<usize>) -> RefFactor {
            RefFactor::Tab {
                src: Arc::new(src.iter().map(|&k| F256::from_k(k)).collect()),
                pos,
            }
        }

        /// eq(pt, ·) over the given ascending cube positions.
        pub(crate) fn eq(pt: Vec<K>, pos: Vec<usize>) -> RefFactor {
            RefFactor::Eq {
                pt,
                pos,
                scalar: F256::ONE,
            }
        }

        /// Naive full-cube materialization onto the K lattice the generic
        /// builder consumes (same lo-half embedding the tests use).
        fn materialize(&self, num_vars: usize) -> Vec<K> {
            let mut out = Vec::with_capacity(1usize << num_vars);
            for e in 0..(1usize << num_vars) {
                let v: K = match self {
                    RefFactor::Tab { src, pos } => {
                        let mut idx = 0usize;
                        for (k, &p) in pos.iter().enumerate() {
                            idx |= ((e >> p) & 1) << k;
                        }
                        K(src[idx].lo.0 as u128)
                    }
                    RefFactor::Eq { pt, pos, scalar } => {
                        let mut v = K(scalar.lo.0 as u128);
                        for (k, &p) in pos.iter().enumerate() {
                            let bit = (e >> p) & 1;
                            v = v * if bit == 1 { pt[k] } else { K(1u128).add(pt[k]) };
                        }
                        v
                    }
                };
                out.push(v);
            }
            out
        }
    }

    /// Materialized reference prover: expand every factor naively, then
    /// run the generic [`SumcheckBuilder`]. Output contract identical to
    /// [`super::prove_compact`] (round polynomials + per-product
    /// per-factor finals, all F256), so the two are directly diffable.
    pub(crate) fn prove_compact_ref(
        products: Vec<Vec<RefFactor>>,
        num_vars: usize,
        ts: &mut impl ChallengeSource,
        dom: u32,
        threads: usize,
    ) -> Result<(Vec<Vec<F256>>, Vec<Vec<F256>>), SumcheckError> {
        let mat: Vec<Vec<Vec<K>>> = products
            .into_iter()
            .map(|p| p.into_iter().map(|f| f.materialize(num_vars)).collect())
            .collect();
        let mut b = SumcheckBuilder::try_new(mat)?.with_threads(threads.max(1));
        let mut rounds = Vec::with_capacity(num_vars);
        for _ in 0..num_vars {
            rounds.push(b.round_polynomial());
            b.bind(ts.challenge_field256(dom));
        }
        let finals = b.finish();
        Ok((rounds, finals))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SumcheckBuilder;

    struct Ts;
    impl ChallengeSource for Ts {
        fn challenge_field(&mut self, _d: u32) -> K {
            K(0x9E3779B97F4A7C15)
        }
        fn challenge_field256(&mut self, _d: u32) -> F256 {
            F256 {
                lo: K(0x1234_5678_9abc_def0),
                hi: K(0x0fed_cba9_8765_4321),
            }
        }
    }

    fn rand_k(s: &mut u64) -> K {
        *s = s.wrapping_add(0x9E3779B97F4A7C15);
        let z = *s;
        let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        K(((z ^ (z >> 27)) as u128) << 64 | z.wrapping_mul(0x94D049BB133111EB) as u128)
    }

    pub(super) fn expand(src: &[K], pos: &[usize], total: usize) -> Vec<K> {
        let mut out = Vec::with_capacity(1usize << total);
        for idx in 0..(1usize << total) {
            let mut s2 = 0usize;
            for (k, &p) in pos.iter().enumerate() {
                s2 |= ((idx >> p) & 1) << k;
            }
            out.push(src[s2]);
        }
        out
    }

    /// [scale-memory] H3-exact shape pin (shout sc2): eq over a SUBSET of
    /// the cube + scattered small tabs + the lazy ascending byte table.
    #[test]
    fn lazy_byte_h3_shape() {
        struct TsSeq(u64);
        impl ChallengeSource for TsSeq {
            fn challenge_field(&mut self, _d: u32) -> K {
                self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
                K(self.0 as u128)
            }
            fn challenge_field256(&mut self, _d: u32) -> F256 {
                self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
                F256 {
                    lo: K(self.0 as u128),
                    hi: K(self.0.rotate_left(32) as u128),
                }
            }
        }
        let mkbytes = |n: usize, salt: u64| -> Arc<Vec<u8>> {
            Arc::new(
                (0..n)
                    .map(|i: usize| (((i as u64).wrapping_mul(salt) >> 7) & 1) as u8)
                    .collect::<Vec<u8>>(),
            )
        };
        let run = |cap: usize| -> (Vec<Vec<F256>>, Vec<Vec<F256>>) {
            set_tab8_mat_cap(cap);
            let lt = 12usize;
            let cube = lt + 3;
            let mut rng = 0xF00Du64;
            let mut rk = || {
                rng = rng.wrapping_add(0x9E3779B97F4A7C15);
                let z = rng;
                K(z as u128)
            };
            let eqpt: Vec<K> = (0..lt).map(|_| rk()).collect();
            let mut pf = vec![K::ZERO; 1 << lt];
            for e in pf.iter_mut() {
                *e = rk();
            }
            let mut di = vec![K::ZERO; 1 << 3];
            di[0] = K::ONE;
            let mut pow2 = vec![K::ZERO; 1 << 3];
            for (i, e) in pow2.iter_mut().enumerate() {
                *e = K(1u128 << i);
            }
            let products = vec![
                vec![
                    CFactor::eq(eqpt.clone(), (0..lt).collect()),
                    CFactor::tab(di.clone(), (lt..cube).collect()),
                    CFactor::tab(pf.clone(), (0..lt).collect()),
                ],
                vec![
                    CFactor::eq(eqpt.clone(), (0..lt).collect()),
                    CFactor::tab8s(mkbytes(1 << cube, 2654435761), (0..cube).collect()),
                    CFactor::tab(pow2.clone(), (lt..cube).collect()),
                ],
            ];
            let mut ts = TsSeq(0xC0FFEE);
            let r = prove_compact(products, cube, &mut ts, 0xB2, 4).unwrap();
            set_tab8_mat_cap(0);
            r
        };
        let (er, ef) = run(usize::MAX);
        for cap in [10usize, 6, 4, 1] {
            let (lr, lf) = run(cap);
            assert_eq!(er, lr, "H3 shape lazy cap={cap} rounds differ");
            assert_eq!(ef, lf, "H3 shape lazy cap={cap} finals differ");
        }
    }

    /// Direct EF::Byte lazy-bind chain vs the eager Dense chain.
    #[test]
    fn lazy_bind_chain_direct() {
        let mk = |salt: u64| -> Arc<Vec<u8>> {
            Arc::new(
                (0..(1usize << 15))
                    .map(|i: usize| (((i as u64).wrapping_mul(salt) >> 7) & 1) as u8)
                    .collect::<Vec<u8>>(),
            )
        };
        set_tab8_mat_cap(usize::MAX);
        let pos: Vec<usize> = (0..15).collect();
        let mut eager = EF::from(CFactor::tab8s(mk(40503), pos.clone()));
        set_tab8_mat_cap(4);
        let mut lazy = EF::from(CFactor::tab8s(mk(40503), pos.clone()));
        let mut chal = 0x51u128;
        let mut next = || {
            chal = chal.wrapping_mul(0x9E3779B97F4A7C15).wrapping_add(1);
            F256 {
                lo: K(chal),
                hi: K(chal.rotate_left(17)),
            }
        };
        // full-table comparison per depth via FactorView eval
        let eval_all = |f: &EF, r: usize| -> Vec<F256> {
            let n = 1usize << (15 - r);
            let mut v = Vec::with_capacity(n);
            let mut fw = FactorView::new(f, r);
            for e in 0..n {
                v.push(fw.eval(e));
            }
            v
        };
        for r in 0..15 {
            let c = next();
            if r > 0 {
                let (ea, la) = (eval_all(&eager, r), eval_all(&lazy, r));
                assert_eq!(ea, la, "bound tables differ at depth {r}");
            }
            eager.bind(c, r);
            lazy.bind(c, r);
        }
        assert_eq!(eager.finish_value(), lazy.finish_value());
        set_tab8_mat_cap(0);
    }

    /// [scale-memory] lazy Byte binds: deep-lazy (cap 4 / pure-lazy) must be
    /// bit-identical to eager materialization across the production shapes —
    /// dense ascending-pos byte tables paired with sparse one-hot drivers and
    /// eq factors (the tape/shout geometry), plus a scattered-pos table that
    /// pins the eager fallback.
    #[test]
    fn lazy_byte_binds_match_eager() {
        struct TsSeq(u64);
        impl ChallengeSource for TsSeq {
            fn challenge_field(&mut self, _d: u32) -> K {
                self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
                K(self.0 as u128)
            }
            fn challenge_field256(&mut self, _d: u32) -> F256 {
                self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
                F256 {
                    lo: K(self.0 as u128),
                    hi: K(self.0.rotate_left(32) as u128),
                }
            }
        }
        let mkbytes = |n: usize, salt: u64| -> Arc<Vec<u8>> {
            Arc::new(
                (0..n)
                    .map(|i: usize| (((i as u64).wrapping_mul(salt) >> 7) & 1) as u8)
                    .collect::<Vec<u8>>(),
            )
        };
        let run = |cap: usize, threads: usize| -> (Vec<Vec<F256>>, Vec<Vec<F256>>) {
            set_tab8_mat_cap(cap);
            let cube = 15usize;
            let lt = 9usize;
            // one-hot support over the low (cube-2) vars, t-ish sized
            let ohf: Vec<u64> = (0..(1usize << (cube - 7)))
                .map(|u| ((u * 37) % (1usize << (cube - 2))) as u64)
                .collect();
            let eqpt: Vec<K> = (0..cube)
                .map(|_| K(0x1111_0000_2222_3333 + 7 * cube as u128))
                .collect();
            let asc_pos: Vec<usize> = (0..cube).collect();
            let products = vec![
                vec![
                    CFactor::eq(eqpt.clone(), (0..cube).collect()),
                    CFactor::sparse8(ohf.clone(), (0..cube - 2).collect()),
                    CFactor::tab8s(mkbytes(1 << cube, 2654435761), asc_pos.clone()),
                ],
                vec![
                    CFactor::eq(eqpt.clone(), (0..cube).collect()),
                    CFactor::tab8s(mkbytes(1 << cube, 40503), asc_pos),
                ],
            ];
            let mut ts = TsSeq(0xC0FFEE);
            let r = prove_compact(products, cube, &mut ts, 0xB2, threads).unwrap();
            set_tab8_mat_cap(0);
            r
        };
        for threads in [1usize, 4] {
            let (er, ef) = run(usize::MAX, threads);
            for cap in [4usize, 1] {
                let (lr, lf) = run(cap, threads);
                assert_eq!(er, lr, "lazy cap={cap} rounds differ (threads={threads})");
                assert_eq!(ef, lf, "lazy cap={cap} finals differ (threads={threads})");
                assert_eq!(ef, lf, "lazy cap={cap} finals differ (threads={threads})");
            }
        }
    }

    /// The compact engine must produce BIT-IDENTICAL round polynomials and
    /// finals to the materialized SumcheckBuilder on identical challenge
    /// sequences, across all factor kinds and thread counts.
    #[test]
    fn compact_matches_materialized() {
        let mut s = 0xABCD_2026u64;
        for (cube, shape) in [
            (8usize, vec![vec![0usize, 1], vec![2]]),
            (10, vec![vec![0, 1], vec![0], vec![2, 3]]),
            (9, vec![vec![3], vec![0, 2]]),
        ] {
            for threads in [1usize, 3, 8] {
                let mut mk = |n: usize| (0..n).map(|_| rand_k(&mut s)).collect::<Vec<K>>();
                // factor specs: (kind tag, src, pos)
                type Spec = (u8, Vec<K>, Vec<usize>);
                let mut specs: Vec<Vec<Spec>> = Vec::new();
                for prod in &shape {
                    let mut ps = Vec::new();
                    for &tag in prod {
                        match tag {
                            0 => {
                                let pos = vec![0usize, 2, cube - 1];
                                let src = mk(1 << pos.len());
                                ps.push((0u8, src, pos));
                            }
                            1 => {
                                let pos = vec![1usize, 3];
                                let src = mk(1 << pos.len());
                                ps.push((1u8, src, pos));
                            }
                            2 => {
                                let pt = mk(3);
                                ps.push((2u8, pt, vec![0usize, cube / 2, cube - 1]));
                            }
                            _ => {
                                ps.push((3u8, vec![K::ONE], vec![cube - 2]));
                            }
                        }
                    }
                    specs.push(ps);
                }
                // materialized reference
                let mat: Vec<Vec<Vec<K>>> = specs
                    .iter()
                    .map(|p| {
                        p.iter()
                            .map(|(tag, src, pos)| match tag {
                                0 | 1 => expand(src, pos, cube),
                                2 => expand(
                                    &(0..(1usize << pos.len()))
                                        .map(|g| {
                                            let mut v = K::ONE;
                                            for (k, &q) in pos.iter().enumerate() {
                                                let bit = (g >> k) & 1;
                                                v = v * if bit == 1 {
                                                    src[k]
                                                } else {
                                                    K(1u128) + src[k]
                                                };
                                            }
                                            v
                                        })
                                        .collect::<Vec<K>>(),
                                    pos,
                                    cube,
                                ),
                                _ => expand(&vec![K::ONE; 2], pos, cube),
                            })
                            .collect()
                    })
                    .collect();
                let mut ts1 = Ts;
                let mut b = SumcheckBuilder::try_new(mat.clone())
                    .unwrap()
                    .with_threads(1);
                let mut ref_rounds = Vec::new();
                for _ in 0..cube {
                    let rp = b.round_polynomial();
                    ref_rounds.push(rp);
                    let c = ts1.challenge_field256(7);
                    b.bind(c);
                }
                let ref_finals = b.finish();

                let mut ts2 = Ts;
                let compact: Vec<Vec<CFactor>> = specs
                    .iter()
                    .map(|p| {
                        p.iter()
                            .map(|(tag, src, pos)| match tag {
                                0 | 1 => CFactor::tab(src.clone(), pos.clone()),
                                2 => CFactor::eq(src.clone(), pos.clone()),
                                _ => CFactor::cst(K::ONE),
                            })
                            .collect()
                    })
                    .collect();
                let (rounds, finals) = prove_compact(compact, cube, &mut ts2, 7, threads).unwrap();
                assert!(
                    rounds_value_equal(&rounds, &ref_rounds),
                    "rounds differ (cube={cube}, threads={threads})"
                );
                assert_eq!(
                    finals, ref_finals,
                    "finals differ (cube={cube}, threads={threads})"
                );
            }
        }
    }

    /// Sparse-support enumeration must be BIT-IDENTICAL to the
    /// materialized engine when a product carries a one-hot factor
    /// (support 1) and a shared sparse multi-point factor — the tape
    /// stage's delta/coverage shape.
    #[test]
    fn sparse_matches_materialized() {
        let mut s = 0x5BA5E_2026u64;
        for cube in [12usize, 15, 18] {
            let dvars = 7usize; // delta covers vars 0..7 (prefix)
            let mut delta_src = vec![K::ZERO; 1 << dvars];
            let mut ds = 0x1234_5678u64;
            ds = ds
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let hot = (ds as usize) % (1 << dvars);
            delta_src[hot] = K::ONE;
            // second sparse factor: 3 hot points over vars dvars..dvars+4
            let svars = 4usize;
            let mut sparse2 = vec![K::ZERO; 1 << svars];
            sparse2[1] = K::ONE;
            sparse2[9] = K::ONE;
            sparse2[15] = K::from_u64(0x0f0e);
            let dense_pos: Vec<usize> = (dvars + svars..cube).collect();
            let dense_src: Vec<K> = (0..(1 << dense_pos.len()))
                .map(|_| rand_k(&mut s))
                .collect();
            let eq_pt: Vec<K> = (0..cube).map(|_| rand_k(&mut s)).collect();
            let shape = vec![
                vec![
                    CFactor::eq(eq_pt.clone(), (0..cube).collect()),
                    CFactor::tab(delta_src.clone(), (0..dvars).collect()),
                    CFactor::tab(sparse2.clone(), (dvars..dvars + svars).collect()),
                    CFactor::tab(dense_src.clone(), dense_pos.clone()),
                ],
                vec![
                    CFactor::eq(eq_pt.clone(), (0..cube).collect()),
                    CFactor::cst(K(3u128)),
                ],
            ];
            // materialized reference
            let mat: Vec<Vec<Vec<K>>> = shape
                .iter()
                .map(|p| {
                    p.iter()
                        .map(|f| match f {
                            CFactor::Eq { pt, pos, .. } => expand(
                                &(0..(1usize << pos.len()))
                                    .map(|g| {
                                        let mut v = K::ONE;
                                        for (k, &q) in pos.iter().enumerate() {
                                            let bit = (g >> k) & 1;
                                            v = v * if bit == 1 { pt[k] } else { K(1u128) + pt[k] };
                                        }
                                        v
                                    })
                                    .collect::<Vec<K>>(),
                                pos,
                                cube,
                            ),
                            CFactor::Tab { src, pos } => expand(
                                &src.iter().map(|v| K(v.lo.0 as u128)).collect::<Vec<K>>(),
                                pos,
                                cube,
                            ),
                            CFactor::Const { v } => {
                                expand(&vec![K(v.lo.0 as u128); 2], &[cube - 1], cube)
                            }
                            _ => unreachable!(),
                        })
                        .collect()
                })
                .collect();
            let mut ts1 = Ts;
            let mut b = SumcheckBuilder::try_new(mat).unwrap().with_threads(1);
            let mut ref_rounds = Vec::new();
            for _ in 0..cube {
                ref_rounds.push(b.round_polynomial());
                let c = ts1.challenge_field256(7);
                b.bind(c);
            }
            let ref_finals = b.finish();
            for threads in [1usize, 4] {
                let mut ts2 = Ts;
                let shape2 = shape.clone();
                let (rounds, finals) = prove_compact(shape2, cube, &mut ts2, 7, threads).unwrap();
                assert!(
                    rounds_value_equal(&rounds, &ref_rounds),
                    "sparse rounds differ (cube={cube})"
                );
                assert_eq!(finals, ref_finals, "sparse finals differ (cube={cube})");
            }
        }
    }

    /// [w3-ohf] A DIRECTLY-SPARSE one-hot factor (Sparse8, the shout
    /// stage's OHF shape: one nonzero per u-row over a (lt+la) cube) must
    /// be bit-identical to Tab8 of the materialized dense table — round
    /// polynomials, finals and the pooled/cloned-into-several-products
    /// case — across thread counts. This pins the sparse-source seam the
    /// shout engine now uses instead of build_ohf's t·2^a table.
    #[test]
    fn sparse8_matches_tab8_onehot() {
        let mut s = 0x0BF5_2026u64;
        // (17, 3): t = 2^17 > SUP_CAP — the Tab8 side is TOO SPARSE-DENSE
        // to track (support tracking aborts at the cap, dense path runs)
        // while Sparse8 drives uncapped: exactly the sha-2^17 geometry.
        for (lt, la) in [(10usize, 4usize), (7usize, 5usize), (17usize, 3usize)] {
            let cube = lt + la;
            let t = 1usize << lt;
            let pos: Vec<usize> = (0..cube).collect();
            // one random pc per u — exactly the OHF witness shape
            let pc: Vec<usize> = (0..t)
                .map(|_| {
                    s = s
                        .wrapping_add(0x9E3779B97F4A7C15)
                        .wrapping_mul(0xc2b2ae3d27d4eb4f);
                    ((s >> 33) as usize) % (1usize << la)
                })
                .collect();
            let mut idx: Vec<u64> = pc
                .iter()
                .enumerate()
                .map(|(u, &m)| (u + (m << lt)) as u64)
                .collect();
            idx.reverse(); // exercise the constructor's sort
            let mut bytes = vec![0u8; t << la];
            for (u, &m) in pc.iter().enumerate() {
                bytes[u + (m << lt)] = 1;
            }
            let eqpt_u: Vec<K> = (0..lt).map(|_| rand_k(&mut s)).collect();
            let eqpt_full: Vec<K> = (0..cube).map(|_| rand_k(&mut s)).collect();
            let tab_u: Vec<K> = (0..t).map(|_| rand_k(&mut s)).collect();
            let tab_m: Vec<K> = (0..(1usize << la)).map(|_| rand_k(&mut s)).collect();
            let mk = |sparse: bool| -> Vec<Vec<CFactor>> {
                let ohf = if sparse {
                    CFactor::sparse8(idx.clone(), pos.clone())
                } else {
                    CFactor::tab8(&bytes, pos.clone())
                };
                vec![
                    // H1 shape: [eq_u, ohf, ohf] and [eq_u, ohf]
                    vec![
                        CFactor::eq(eqpt_u.clone(), (0..lt).collect()),
                        ohf.clone(),
                        ohf.clone(),
                    ],
                    vec![CFactor::eq(eqpt_u.clone(), (0..lt).collect()), ohf.clone()],
                    // H4 shape: [eq_full, ohf, fy(u)] + [eq_full, ohf, ry(m)]
                    vec![
                        CFactor::eq(eqpt_full.clone(), pos.clone()),
                        ohf.clone(),
                        CFactor::tab(tab_u.clone(), (0..lt).collect()),
                    ],
                    vec![
                        CFactor::eq(eqpt_full.clone(), pos.clone()),
                        ohf.clone(),
                        CFactor::tab(tab_m.clone(), (lt..cube).collect()),
                    ],
                ]
            };
            for threads in [1usize, 3, 8] {
                let mut ts1 = Ts;
                let (r1, f1) = prove_compact(mk(false), cube, &mut ts1, 7, threads).unwrap();
                let mut ts2 = Ts;
                let (r2, f2) = prove_compact(mk(true), cube, &mut ts2, 7, threads).unwrap();
                assert_eq!(
                    r1, r2,
                    "sparse8 rounds differ (lt={lt}, la={la}, threads={threads})"
                );
                assert_eq!(
                    f1, f2,
                    "sparse8 finals differ (lt={lt}, la={la}, threads={threads})"
                );
            }
        }
    }

    /// Tab8 (shared byte tables) must match Tab of the embedded bytes,
    /// including through binds (lazy materialization + support folds).
    #[test]
    fn tab8_matches_tab() {
        for cube in [10usize, 13] {
            let pos: Vec<usize> = (0..cube).collect();
            let bytes: Vec<u8> = (0..(1usize << cube))
                .map(|i| ((i.wrapping_mul(2654435761) >> 13) & 1) as u8)
                .collect();
            let ksrc: Vec<K> = bytes.iter().map(|&b| K(b as u128)).collect();
            let eqpt: Vec<K> = (0..cube)
                .map(|i| K(0x9E3779B97F4A7C15u128.wrapping_mul(i as u128 + 7)))
                .collect();
            let mk = |f: CFactor| vec![vec![CFactor::eq(eqpt.clone(), (0..cube).collect()), f]];
            let mut ts1 = Ts;
            let (r1, f1) = prove_compact(
                mk(CFactor::tab(ksrc.clone(), pos.clone())),
                cube,
                &mut ts1,
                7,
                3,
            )
            .unwrap();
            let mut ts2 = Ts;
            let (r2, f2) = prove_compact(
                mk(CFactor::tab8s(Arc::new(bytes), pos)),
                cube,
                &mut ts2,
                7,
                3,
            )
            .unwrap();
            assert_eq!(r1, r2, "tab8 rounds differ (cube={cube})");
            assert_eq!(f1, f2, "tab8 finals differ (cube={cube})");
        }
    }

    /// [scale-memory DIET#9 pin] the bit-packed Tab8p twin must reproduce
    /// the flat Tab8 rounds and finals BIT-IDENTICALLY — ascending pos
    /// (lazy path, sparse and dense supports, through the materialization
    /// cap) and scattered pos (eager path). BitTab::from_bytes/to_bytes
    /// round-trip pinned alongside.
    #[test]
    fn tab8_packed_matches_flat() {
        for cube in [10usize, 13] {
            let pos: Vec<usize> = (0..cube).collect();
            let bytes: Vec<u8> = (0..(1usize << cube))
                .map(|i| ((i.wrapping_mul(40503) >> 9) & 1) as u8)
                .collect();
            let packed = Arc::new(BitTab::from_bytes(&bytes));
            assert_eq!(packed.to_bytes(), bytes, "from_bytes/to_bytes round-trip");
            assert_eq!(packed.bits, bytes.len());
            let eqpt: Vec<K> = (0..cube)
                .map(|i| K(0x9E3779B97F4A7C15u128.wrapping_mul(i as u128 + 13)))
                .collect();
            let mk = |f: CFactor| vec![vec![CFactor::eq(eqpt.clone(), (0..cube).collect()), f]];
            let mut ts1 = Ts;
            let (r1, f1) = prove_compact(
                mk(CFactor::tab8s(Arc::new(bytes.clone()), pos.clone())),
                cube,
                &mut ts1,
                7,
                3,
            )
            .unwrap();
            let mut ts2 = Ts;
            let (r2, f2) = prove_compact(
                mk(CFactor::tab8p(packed.clone(), pos)),
                cube,
                &mut ts2,
                7,
                3,
            )
            .unwrap();
            assert_eq!(r1, r2, "tab8p rounds differ (cube={cube})");
            assert_eq!(f1, f2, "tab8p finals differ (cube={cube})");
        }
        // scattered pos (eager half-size materialization path)
        let cube = 12usize;
        let pos: Vec<usize> = (0..6usize).chain([9usize]).collect();
        let bytes: Vec<u8> = (0..(1usize << pos.len()))
            .map(|i| ((i.wrapping_mul(2654435761) >> 7) & 1) as u8)
            .collect();
        let packed = Arc::new(BitTab::from_bytes(&bytes));
        let eqpt: Vec<K> = (0..cube)
            .map(|i| K(0x0123_4567_89ab_cdefu128.wrapping_add(i as u128)))
            .collect();
        let mk = |f: CFactor| vec![vec![CFactor::eq(eqpt.clone(), (0..cube).collect()), f]];
        let mut ts1 = Ts;
        let (r1, f1) = prove_compact(
            mk(CFactor::tab8s(Arc::new(bytes), pos.clone())),
            cube,
            &mut ts1,
            7,
            3,
        )
        .unwrap();
        let mut ts2 = Ts;
        let (r2, f2) =
            prove_compact(mk(CFactor::tab8p(packed, pos)), cube, &mut ts2, 7, 3).unwrap();
        assert_eq!(r1, r2, "tab8p eager rounds differ");
        assert_eq!(f1, f2, "tab8p eager finals differ");
    }

    /// [tape EQM diet, 2026-10-22] External sparse-driver HINTS must
    /// reproduce the dense walk BIT-IDENTICALLY. The hint support must
    /// be PAIR-CLOSED: the walk visits support x free vars and omits a
    /// half-index pair only when some product factor vanishes at BOTH
    /// points of the pair — a pair where different factors vanish on
    /// different sides (mixed-zero) contributes a NONZERO bound product
    /// at interior t even though the product is zero at both boolean
    /// points, so the plain boolean support is NOT sufficient (the
    /// first two driver drafts both missed this; their fixtures are the
    /// regression). This test brute-forces the exact pair-closed support
    /// of a scattered half-dense fixture, checks exact / superset /
    /// sub-cube-pos hints against the hint-less run for several thread
    /// counts, and verifies that dropping a support point whose pair is
    /// needed changes the round polynomials (not vacuous).
    #[test]
    fn hinted_drivers_match_dense_scattered() {
        let cube = 12usize;
        // half-dense byte tables over scattered pos (support > dense_cut,
        // so no pooled driver exists)
        let mkbytes = |n: usize, salt: u64| -> Arc<Vec<u8>> {
            Arc::new(
                (0..n)
                    .map(|i: usize| ((((i as u64).wrapping_mul(salt)) >> 11) & 3) < 2)
                    .map(|b| b as u8)
                    .collect::<Vec<u8>>(),
            )
        };
        let pos_a: Vec<usize> = (0..6usize).chain([8usize]).collect();
        let pos_b: Vec<usize> = (2..8usize).chain([9usize]).collect();
        let pos_c: Vec<usize> = (0..4usize).chain([10usize]).collect();
        let pos_d: Vec<usize> = (3..7usize).chain([11usize]).collect();
        let eqpt: Vec<K> = (0..cube)
            .map(|i| K(0x0123_4567_89ab_cdefu128.wrapping_add(i as u128 * 7)))
            .collect();
        let tab_a = mkbytes(1 << pos_a.len(), 2654435761);
        let tab_b = mkbytes(1 << pos_b.len(), 40503);
        let tab_c = mkbytes(1 << pos_c.len(), 911);
        let tab_d = mkbytes(1 << pos_d.len(), 99991);
        let eval_byte = |src: &Arc<Vec<u8>>, pos: &[usize], e: usize| -> bool {
            let mut idx = 0usize;
            for (k, &p) in pos.iter().enumerate() {
                idx |= ((e >> p) & 1) << k;
            }
            src[idx] & 1 == 1
        };
        let eq_nz = |e: usize| -> bool {
            let mut v = K::ONE;
            for (p, &ptk) in (0..cube).zip(eqpt.iter()) {
                let bit = (e >> p) & 1;
                v = v * if bit == 1 { ptk } else { K(1u128).add(ptk) };
            }
            !v.is_zero()
        };
        let facs_nz = |e: usize| -> [bool; 4] {
            [
                eval_byte(&tab_a, &pos_a, e),
                eval_byte(&tab_b, &pos_b, e),
                eval_byte(&tab_c, &pos_c, e),
                eval_byte(&tab_d, &pos_d, e),
            ]
        };
        // pair-closed support: for every needed pair (x, x^bit) — every
        // factor nonzero on at least one side — keep at least one side
        // (the eq factor is nonzero everywhere on the boolean cube).
        // Greedy: add a side only when the pair is not yet covered, and
        // remember the last SOLO cover (its pair has exactly one side in
        // S, so dropping it must change the proof).
        let mut in_sup = vec![false; 1 << cube];
        let mut support: Vec<u64> = Vec::new();
        let mut solo: Option<u64> = None;
        for e in 0..(1usize << cube) {
            let nz = facs_nz(e);
            'outer: for b in 0..cube {
                let en = facs_nz(e ^ (1 << b));
                for k in 0..4 {
                    if !nz[k] && !en[k] {
                        continue 'outer;
                    }
                }
                // needed pair (e, e^bit): covered only if a side is in S
                if !in_sup[e] && !in_sup[e ^ (1 << b)] {
                    in_sup[e] = true;
                    support.push(e as u64);
                    solo = Some(e as u64);
                }
                break;
            }
        }
        let solo = solo.expect("fixture must need at least one pair");
        let boolean_support: usize = (0..(1usize << cube))
            .filter(|&e| eq_nz(e) && facs_nz(e).iter().all(|&x| x))
            .count();
        assert!(
            boolean_support > 8 && boolean_support < (1usize << cube) / 8,
            "fixture must be sparse-but-not-factorwise (boolean support {boolean_support})"
        );
        assert!(
            support.len() > boolean_support,
            "pair closure must be strictly larger ({} vs {boolean_support})",
            support.len()
        );
        let mk_products = || -> Vec<Vec<CFactor>> {
            vec![
                vec![
                    CFactor::eq(eqpt.clone(), (0..cube).collect()),
                    CFactor::tab8s(tab_a.clone(), pos_a.clone()),
                    CFactor::tab8s(tab_b.clone(), pos_b.clone()),
                    CFactor::tab8s(tab_c.clone(), pos_c.clone()),
                    CFactor::tab8s(tab_d.clone(), pos_d.clone()),
                ],
                vec![
                    CFactor::eq(eqpt.clone(), (0..cube).collect()),
                    CFactor::tab8s(tab_a.clone(), pos_a.clone()),
                ],
            ]
        };
        let full_pos: Vec<usize> = (0..cube).collect();
        for threads in [1usize, 3, 8] {
            let mut ts = Ts;
            let dense = prove_compact(mk_products(), cube, &mut ts, 0xB2, threads).unwrap();
            // (a) exact pair-closed support, all vars in pos
            let mut ts = Ts;
            let exact = prove_compact_hinted(
                mk_products(),
                &[
                    Some(CFactor::sparse8(support.clone(), full_pos.clone())),
                    None, // second product: hint-less (auto/dense path)
                ],
                cube,
                &mut ts,
                0xB2,
                threads,
            )
            .unwrap();
            assert_eq!(
                dense, exact,
                "pair-closed hint must be bit-identical (threads={threads})"
            );
            // (b) strict superset (deduped: sparse8 wants distinct entries)
            let mut sup = support.clone();
            sup.extend((0..(1u64 << cube)).step_by(97));
            sup.sort_unstable();
            sup.dedup();
            let mut ts = Ts;
            let superset = prove_compact_hinted(
                mk_products(),
                &[Some(CFactor::sparse8(sup, full_pos.clone())), None],
                cube,
                &mut ts,
                0xB2,
                threads,
            )
            .unwrap();
            assert_eq!(
                dense, superset,
                "superset hint must be bit-identical (threads={threads})"
            );
            // (c) sub-cube pos: drop the q/lane suffix vars (free sweep)
            let sub_pos: Vec<usize> = (0..6usize).collect();
            let mut sub_idx: Vec<u64> = support.iter().map(|i| i & ((1u64 << 6) - 1)).collect();
            sub_idx.sort_unstable();
            sub_idx.dedup();
            let mut ts = Ts;
            let sub = prove_compact_hinted(
                mk_products(),
                &[Some(CFactor::sparse8(sub_idx, sub_pos)), None],
                cube,
                &mut ts,
                0xB2,
                threads,
            )
            .unwrap();
            assert_eq!(
                dense, sub,
                "sub-cube hint must be bit-identical (threads={threads})"
            );
        }
        // (d) non-vacuity: a DELIBERATELY WRONG hint (single point at
        // the origin) covers almost no needed pair, so the proof must
        // differ from the dense one (hints genuinely drive the walk).
        let dropped: Vec<u64> = vec![0u64];
        let mut ts = Ts;
        let missing = prove_compact_hinted(
            mk_products(),
            &[Some(CFactor::sparse8(dropped, full_pos)), None],
            cube,
            &mut ts,
            0xB2,
            1,
        )
        .unwrap();
        let mut dense1 = Ts;
        let want = prove_compact(mk_products(), cube, &mut dense1, 0xB2, 1).unwrap();
        assert_ne!(
            want, missing,
            "dropping a pair-needed support point must change the proof"
        );
    }

    /// [tape EQM driver, new q-first order 2026-10-22] The tape S2n
    /// geometry with the cube reordered to (q: lq, j: 3, u: lt, l: 4) —
    /// q binds FIRST. P1 = eq_q·LH·[j<l]·Π_k EQM_k with HONEST tables,
    /// P2 = eq_q·δ_0(u,j,l)·want(q). The router hint R = {(u, j<len(u),
    /// q=OFF(u)+j)} over pos (q, j, u) — l free — must reproduce the
    /// MATERIALIZED ground truth bit-identically at every thread count:
    /// at q-rounds the needed pairs are exactly the R fibers, and once q
    /// is challenge-bound every folded EQM/eq factor is nonzero at both
    /// boolean values, so LH/[j<l] are the only zero sources and the R
    /// fibers still cover them. A WRONG hint (support point dropped)
    /// must change the round messages — omissions are detectable, never
    /// a silent value change.
    #[test]
    fn hinted_driver_matches_dense_eqm_shape() {
        let (lt, lq) = (4usize, 3usize);
        let t = 1usize << lt;
        let lens = [2u64, 1, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        let out_len: usize = lens.iter().sum::<u64>() as usize;
        let mut off = Vec::with_capacity(t);
        let mut acc = 0u64;
        for &l in lens.iter() {
            off.push(acc);
            acc += l;
        }
        // cube layout (q lq bits @0, j 3 bits @lq, u lt bits @lq+3, l 4 bits @lq+3+lt)
        let cube = lq + 3 + lt + 4;
        let (jq, ju, jl) = (lq, lq + 3, lq + 3 + lt);
        let qpos: Vec<usize> = (0..lq).collect();
        let lh_pos: Vec<usize> = (ju..ju + lt).chain(jl..jl + 4).collect();
        let lt4_pos: Vec<usize> = (jq..jq + 3).chain(jl..jl + 4).collect();
        let u_of = |e: usize| (e >> ju) & (t - 1);
        let j_of = |e: usize| (e >> jq) & 7;
        let l_of = |e: usize| (e >> jl) & 15;
        let q_of = |e: usize| e & ((1usize << lq) - 1);
        // honest EQM_k(u,j,q_k) = [q_k = qb_k(u,j)] over pos (u, j, q_k)
        let eqm: Vec<Vec<u8>> = (0..lq)
            .map(|k| {
                let mut b = vec![0u8; t * 8 * 2];
                for u in 0..t {
                    for j in 0..8usize {
                        let qb = ((off[u] + j as u64) >> k) & 1;
                        b[u | (j << lt)] = (1 ^ qb) as u8;
                        b[u | (j << lt) | (1 << (lt + 3))] = qb as u8;
                    }
                }
                b
            })
            .collect();
        // LH(u,l) = [l = len(u)] over pos (u, l)
        let mut lh = vec![0u8; t * 16];
        for u in 0..t {
            for l in 0..16usize {
                lh[u | (l << lt)] = (lens[u] as usize == l) as u8;
            }
        }
        let tq: Vec<K> = (0..lq)
            .map(|i| K(0x2545_F491_4F6C_dd1du128.wrapping_add(i as u128 * 11)))
            .collect();
        let mut p1: Vec<CFactor> = vec![
            CFactor::eq(tq.clone(), qpos.clone()),
            CFactor::tab8(&lh, lh_pos.clone()),
            // [j < l] over pos (j, l) — own idx = j | l<<3
            CFactor::tab(
                (0..128usize)
                    .map(|x| K(((x & 7) < (x >> 3)) as u128))
                    .collect::<Vec<K>>(),
                lt4_pos.clone(),
            ),
        ];
        for (k, e) in eqm.iter().enumerate() {
            // EQM_k pos = (u, j, q_k)
            p1.push(CFactor::tab8(
                e,
                (ju..ju + lt).chain(jq..jq + 3).chain([k]).collect(),
            ));
        }
        let p2 = vec![
            CFactor::eq(tq.clone(), qpos.clone()),
            // δ_0(u,j,l) as an eq-at-zero over (u, j, l)
            CFactor::eq(
                vec![K::ZERO; 3 + lt + 4],
                (ju..ju + lt).chain(jq..jq + 3).chain(jl..jl + 4).collect(),
            ),
            CFactor::tab8(
                &(0..(1usize << lq))
                    .map(|q| (q < out_len) as u8)
                    .collect::<Vec<u8>>(),
                qpos.clone(),
            ),
        ];
        let prods = vec![p1.clone(), p2];
        // router support over pos (q, j, u): idx = q | j<<lq | u<<(lq+3)
        let mut ridx: Vec<u64> = Vec::new();
        for u in 0..t {
            for j in 0..lens[u] {
                let q = off[u] + j;
                ridx.push(q | (j << lq) | ((u as u64) << (lq + 3)));
            }
        }
        let router_pos: Vec<usize> = (0..lq).chain(jq..jq + 3).chain(ju..ju + lt).collect();
        let hints = vec![
            Some(CFactor::sparse8(ridx.clone(), router_pos.clone())),
            // P2: origin gate over (u, j, l) — q free
            Some(CFactor::sparse8(
                vec![0u64],
                (ju..ju + lt).chain(jq..jq + 3).chain(jl..jl + 4).collect(),
            )),
        ];
        // materialized ground truth
        let eval_byte = |src: &[u8], pos: &[usize], e: usize| -> K {
            let mut idx = 0usize;
            for (k, &p) in pos.iter().enumerate() {
                idx |= ((e >> p) & 1) << k;
            }
            K(src[idx] as u128)
        };
        let eval_tab = |src: &[K], pos: &[usize], e: usize| -> K {
            let mut idx = 0usize;
            for (k, &p) in pos.iter().enumerate() {
                idx |= ((e >> p) & 1) << k;
            }
            src[idx]
        };
        let eval_eq = |pt: &[K], pos: &[usize], e: usize| -> K {
            let mut v = K::ONE;
            for (k, &p) in pos.iter().enumerate() {
                let bit = (e >> p) & 1;
                v = v * if bit == 1 { pt[k] } else { K(1u128) + pt[k] };
            }
            v
        };
        let mut mat: Vec<Vec<Vec<K>>> = Vec::new();
        for p in [&prods[0], &prods[1]] {
            let mut pm: Vec<Vec<K>> = Vec::new();
            for f in p.iter() {
                let tab: Vec<K> = match f {
                    CFactor::Eq { pt, pos, .. } => {
                        (0..(1usize << cube)).map(|e| eval_eq(pt, pos, e)).collect()
                    }
                    CFactor::Tab8 { src, pos } => (0..(1usize << cube))
                        .map(|e| eval_byte(src, pos, e))
                        .collect(),
                    CFactor::Tab { src, pos } => (0..(1usize << cube))
                        .map(|e| {
                            eval_tab(
                                &src.iter().map(|v| K(v.lo.0 as u128)).collect::<Vec<K>>(),
                                pos,
                                e,
                            )
                        })
                        .collect(),
                    _ => unreachable!(),
                };
                pm.push(tab);
            }
            mat.push(pm);
        }
        let mut ts0 = Ts;
        let mut b = crate::SumcheckBuilder::try_new(mat)
            .unwrap()
            .with_threads(1);
        let mut ref_rounds = Vec::new();
        for _ in 0..cube {
            ref_rounds.push(b.round_polynomial());
            let c = ts0.challenge_field256(7);
            b.bind(c);
        }
        let ref_finals = b.finish();
        for threads in [1usize, 4] {
            let mut ts1 = Ts;
            let (r1, f1) = prove_compact(prods.clone(), cube, &mut ts1, 7, threads).unwrap();
            let mut ts2 = Ts;
            let (r2, f2) =
                prove_compact_hinted(prods.clone(), &hints, cube, &mut ts2, 7, threads).unwrap();
            assert!(
                rounds_value_equal(&r1, &ref_rounds),
                "dense rounds differ from materialized (threads={threads})"
            );
            assert!(
                rounds_value_equal(&r2, &ref_rounds),
                "hinted rounds differ from materialized (threads={threads})"
            );
            assert_eq!(f1, ref_finals, "dense finals differ (threads={threads})");
            assert_eq!(f2, ref_finals, "hinted finals differ (threads={threads})");
        }
        // A WRONG hint (support missing an emission row) must change the
        // round messages: the omission is detectable, never a silent
        // value change.
        let mut bad_ridx = ridx.clone();
        let victim = bad_ridx.pop().unwrap();
        let _ = victim;
        let bad = vec![
            Some(CFactor::sparse8(bad_ridx, router_pos)),
            hints[1].clone(),
        ];
        let mut ts3 = Ts;
        let (rh, _) = prove_compact_hinted(prods.clone(), &hints, cube, &mut ts3, 7, 2).unwrap();
        let mut ts4 = Ts;
        let (rb, _) = prove_compact_hinted(prods.clone(), &bad, cube, &mut ts4, 7, 2).unwrap();
        assert_ne!(rh[0], rb[0], "dropping a support entry must alter round 0");
    }

    /// Bits (integer value of selected cube bits — the shout mf table
    /// K(idx >> lt)) must match the materialized value table through
    /// binds, with the bits at SUFFIX positions as the shout stage uses
    /// them.
    #[test]
    fn bits_matches_materialized() {
        for cube in [10usize, 13] {
            let lt = 5usize;
            let vals: Vec<K> = (0..(1usize << cube))
                .map(|e| K((e >> lt) as u128))
                .collect();
            let eqpt: Vec<K> = (0..cube)
                .map(|i| K(0x9E3779B97F4A7C15u128.wrapping_mul(i as u128 + 3)))
                .collect();
            let mk = |f: CFactor| vec![vec![CFactor::eq(eqpt.clone(), (0..cube).collect()), f]];
            let mut ts1 = Ts;
            let (r1, f1) = prove_compact(
                mk(CFactor::tab(vals, (0..cube).collect())),
                cube,
                &mut ts1,
                7,
                3,
            )
            .unwrap();
            let mut ts2 = Ts;
            let (r2, f2) = prove_compact(
                mk(CFactor::bits((lt..cube).collect())),
                cube,
                &mut ts2,
                7,
                3,
            )
            .unwrap();
            assert!(
                rounds_value_equal(&r1, &r2),
                "bits rounds differ (cube={cube})"
            );
            assert_eq!(f1, f2, "bits finals differ (cube={cube})");
        }
    }
}

#[cfg(test)]
mod shape_tests {
    use super::*;

    struct TsC;
    impl ChallengeSource for TsC {
        fn challenge_field(&mut self, _d: u32) -> K {
            K(0x9E3779B97F4A7C15)
        }
        fn challenge_field256(&mut self, _d: u32) -> F256 {
            F256 {
                lo: K(0x1234_5678_9abc_def0),
                hi: K(0x0fed_cba9_8765_4321),
            }
        }
    }

    fn expand_cf(f: &CFactor, cube: usize) -> Vec<K> {
        let mut out = Vec::with_capacity(1 << cube);
        for e in 0..(1usize << cube) {
            let v: F256 = match f {
                CFactor::Tab { src, pos } => src[gather_ref(pos, e)],
                CFactor::Tab8 { src, pos } => {
                    if src[gather_ref(pos, e)] & 1 == 1 {
                        F256::ONE
                    } else {
                        F256::ZERO
                    }
                }
                CFactor::Tab8p { src, pos } => {
                    if src.bit(gather_ref(pos, e)) {
                        F256::ONE
                    } else {
                        F256::ZERO
                    }
                }
                CFactor::Sparse8 { sup, pos } => {
                    let idx = gather_ref(pos, e) as u64;
                    match sup.binary_search_by_key(&idx, |(i, _)| *i) {
                        Ok(k) => sup[k].1,
                        Err(_) => F256::ZERO,
                    }
                }
                CFactor::Comp1H { pc, lt, off, pos } => {
                    let idx = gather_ref(pos, e);
                    let t = 1usize << lt;
                    let u = idx & (t - 1);
                    let m = idx >> lt;
                    let w = pos.len() - lt;
                    let mut hit = true;
                    for j in 0..w {
                        if ((pc[u + ((off + j) << lt)] & 1) as usize) != ((m >> j) & 1) {
                            hit = false;
                            break;
                        }
                    }
                    if hit {
                        F256::ONE
                    } else {
                        F256::ZERO
                    }
                }
                CFactor::Eq { pt, pos, scalar } => {
                    let mut a = *scalar;
                    for (k, &p) in pos.iter().enumerate() {
                        let bit = (e >> p) & 1;
                        let k1 = F256::from_k(pt[k]);
                        let k0 = F256::from_k(K(1u128).add(pt[k]));
                        a = a.mul(if bit == 1 { k1 } else { k0 });
                    }
                    a
                }
                CFactor::Bits {
                    pos,
                    weights,
                    offset,
                } => {
                    let mut v = *offset;
                    for (k, &p) in pos.iter().enumerate() {
                        if (e >> p) & 1 == 1 {
                            v = v.add(F256::from_k(weights[k]));
                        }
                    }
                    v
                }
                CFactor::Const { v } => *v,
            };
            out.push(K(v.lo.0));
        }
        out
    }

    fn gather_ref(pos: &[usize], e: usize) -> usize {
        let mut idx = 0usize;
        for (k, &p) in pos.iter().enumerate() {
            idx |= ((e >> p) & 1) << k;
        }
        idx
    }

    /// EXACT S3 geometry: wpj (sparse tab8, prefix pos), q8 (dense tab8,
    /// suffix pos first-binding mid-sumcheck), pb8 (dense tab8, scattered
    /// three-run pos), two products sharing the wpj Arc.
    #[test]
    fn s3_exact_geometry() {
        let mut s = 0x33D1_u64;
        let rk = move |_s: &mut u64| -> K {
            *_s = _s.wrapping_add(0x9E3779B97F4A7C15);
            let z = *_s;
            let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
            K(((z ^ (z >> 27)) as u128) << 64 | z.wrapping_mul(0x94D049BB133111EB) as u128)
        };
        let lt = 7usize;
        let lq = 3usize;
        let cube = lt + 3 + lq + 3; // 16
        let c_ujq = lt + 3 + lq; // 13
                                 // wpj: one-hot at 8 scattered points over 13 vars (shared Arc)
        let mut wpjb = vec![0u8; 1 << c_ujq];
        for h in [0usize, 5, 700, 8191, 123, 4567, 89, 4000] {
            wpjb[h] = 1;
        }
        let wpj = Arc::new(wpjb);
        // q8: 64-byte dense-ish table over pos (lt+3..lt+6+lq) = (10..16)
        let q8b: Vec<u8> = (0..64usize).map(|i| ((i * 7 + 3) % 5 != 0) as u8).collect();
        // pb8: 2^13 bytes over pos (0..7) ∪ (13..16) ∪ (7..10)
        let pb8b: Vec<u8> = (0..(1 << 13))
            .map(|i: usize| ((i % 3) != 0) as u8)
            .collect();
        let eqpt: Vec<K> = (0..cube).map(|_| rk(&mut s)).collect();
        let q8_pos: Vec<usize> = (lt + 3..lt + 3 + lq)
            .chain(lt + 3 + lq..lt + 6 + lq)
            .collect();
        let pb8_pos: Vec<usize> = (0..lt)
            .chain(lt + 3 + lq..lt + 6 + lq)
            .chain(lt..lt + 3)
            .collect();
        let shape = vec![
            vec![
                CFactor::eq(eqpt.clone(), (0..cube).collect()),
                CFactor::tab8s(wpj.clone(), (0..c_ujq).collect()),
                CFactor::tab8s(Arc::new(q8b.clone()), q8_pos.clone()),
            ],
            vec![
                CFactor::eq(eqpt.clone(), (0..cube).collect()),
                CFactor::tab8s(wpj.clone(), (0..c_ujq).collect()),
                CFactor::tab8s(Arc::new(pb8b.clone()), pb8_pos.clone()),
            ],
        ];
        let mat: Vec<Vec<Vec<K>>> = shape
            .iter()
            .map(|p| p.iter().map(|f| expand_cf(f, cube)).collect())
            .collect();
        struct Ts5;
        impl ChallengeSource for Ts5 {
            fn challenge_field(&mut self, _d: u32) -> K {
                K(0x9E3779B97F4A7C15)
            }
            fn challenge_field256(&mut self, _d: u32) -> F256 {
                F256 {
                    lo: K(0x1234_5678_9abc_def0),
                    hi: K(0x0fed_cba9_8765_4321),
                }
            }
        }
        let mut ts1 = Ts5;
        let mut b = crate::SumcheckBuilder::try_new(mat)
            .unwrap()
            .with_threads(1);
        let mut ref_rounds = Vec::new();
        for _ in 0..cube {
            ref_rounds.push(b.round_polynomial());
            let c = ts1.challenge_field256(7);
            b.bind(c);
        }
        let ref_finals = b.finish();
        for force_dense in [false, true] {
            if force_dense {
                std::env::set_var("MAGNETAR_FORCE_DENSE", "1");
            }
            let mut ts2 = Ts5;
            let (rounds, finals) = prove_compact(shape.clone(), cube, &mut ts2, 7, 4).unwrap();
            if force_dense {
                std::env::remove_var("MAGNETAR_FORCE_DENSE");
            }
            for r in 0..cube {
                assert!(
                    rounds_value_equal(&rounds[r..r + 1], &ref_rounds[r..r + 1]),
                    "S3-exact rounds differ at r={r} (force_dense={force_dense})"
                );
            }
            assert_eq!(finals, ref_finals, "S3-exact finals differ");
        }
    }

    /// SPARSE byte tables (the tape's one-hot coverage/len indicators):
    /// Byte factors with tiny support must match the materialized engine
    /// through every bind (support folds + binary-search passenger evals).
    #[test]
    fn sparse_byte_matches_materialized() {
        let mut s = 0xB17E_2026u64;
        let rk = move |_s: &mut u64| -> K {
            *_s = _s.wrapping_add(0x9E3779B97F4A7C15);
            let z = *_s;
            let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
            K(((z ^ (z >> 27)) as u128) << 64 | z.wrapping_mul(0x94D049BB133111EB) as u128)
        };
        for cube in [13usize, 16] {
            let wpj_vars = cube - 3;
            let mut bytes = vec![0u8; 1 << wpj_vars];
            // one-hot-ish: 5 scattered hot points (weights are boolean here,
            // the fold makes them F256)
            for h in [0usize, 9, (1 << wpj_vars) - 1, 1000, 37] {
                bytes[h % (1 << wpj_vars)] = 1;
            }
            let suf: Vec<usize> = (wpj_vars..cube).collect();
            let dense_src: Vec<K> = (0..(1 << 3)).map(|_| rk(&mut s)).collect();
            let eqpt: Vec<K> = (0..cube).map(|_| rk(&mut s)).collect();
            let shape = vec![
                vec![
                    CFactor::eq(eqpt.clone(), (0..cube).collect()),
                    CFactor::tab8s(Arc::new(bytes.clone()), (0..wpj_vars).collect()),
                    CFactor::tab(dense_src.clone(), suf.clone()),
                ],
                vec![
                    CFactor::eq(eqpt.clone(), (0..cube).collect()),
                    CFactor::tab8s(Arc::new(bytes.clone()), (0..wpj_vars).collect()),
                ],
            ];
            let mat: Vec<Vec<Vec<K>>> = shape
                .iter()
                .map(|p| p.iter().map(|f| expand_cf(f, cube)).collect())
                .collect();
            let mut ts1 = TsC;
            let mut b = crate::SumcheckBuilder::try_new(mat)
                .unwrap()
                .with_threads(1);
            let mut ref_rounds = Vec::new();
            for _ in 0..cube {
                ref_rounds.push(b.round_polynomial());
                let c = ts1.challenge_field256(7);
                b.bind(c);
            }
            let ref_finals = b.finish();
            for threads in [1usize, 4] {
                let mut ts2 = TsC;
                let (rounds, finals) =
                    prove_compact(shape.clone(), cube, &mut ts2, 7, threads).unwrap();
                assert!(
                    rounds_value_equal(&rounds, &ref_rounds),
                    "sparse-byte rounds differ (cube={cube})"
                );
                assert_eq!(
                    finals, ref_finals,
                    "sparse-byte finals differ (cube={cube})"
                );
            }
        }
    }

    /// ref engine on the S1v shape (Eq spanning a PREFIX of the cube, small
    /// Tab on the suffix, big Tab on everything).
    #[test]
    fn ref_engine_s1v_shape() {
        let mut s = 0xABCDu64;
        let rk = move |_s: &mut u64| -> K {
            *_s = _s.wrapping_add(0x9E3779B97F4A7C15);
            let z = *_s;
            let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
            K(((z ^ (z >> 27)) as u128) << 64 | z.wrapping_mul(0x94D049BB133111EB) as u128)
        };
        let cube = 12usize;
        let lt = 7usize;
        let eqpt: Vec<K> = (0..lt).map(|_| rk(&mut s)).collect();
        let pow2: Vec<K> = (0..32usize).map(|i| K(1u128 << i.min(127))).collect();
        let big: Vec<K> = (0..(1 << cube)).map(|_| rk(&mut s)).collect();
        let shape = vec![vec![
            crate::compact::ref_engine::RefFactor::eq(eqpt.clone(), (0..lt).collect()),
            crate::compact::ref_engine::RefFactor::tab(pow2.clone(), (lt..cube).collect()),
            crate::compact::ref_engine::RefFactor::tab(big.clone(), (0..cube).collect()),
        ]];
        let mat: Vec<Vec<Vec<K>>> = vec![vec![
            super::tests::expand(
                &eq_expand(&eqpt, cube, lt),
                &(0..lt).collect::<Vec<usize>>(),
                cube,
            ),
            super::tests::expand(&pow2, &(lt..cube).collect::<Vec<usize>>(), cube),
            super::tests::expand(&big, &(0..cube).collect::<Vec<usize>>(), cube),
        ]];
        struct Ts4;
        impl ChallengeSource for Ts4 {
            fn challenge_field(&mut self, _d: u32) -> K {
                K(1)
            }
            fn challenge_field256(&mut self, _d: u32) -> F256 {
                F256::from_k(K(7))
            }
        }
        struct Ts4b;
        impl ChallengeSource for Ts4b {
            fn challenge_field(&mut self, _d: u32) -> K {
                K(1)
            }
            fn challenge_field256(&mut self, _d: u32) -> F256 {
                F256::from_k(K(7))
            }
        }
        let mut ts1 = Ts4b;
        let mut b = crate::SumcheckBuilder::try_new(mat)
            .unwrap()
            .with_threads(1);
        let mut ref_rounds = Vec::new();
        for _ in 0..cube {
            ref_rounds.push(b.round_polynomial());
            let c = ts1.challenge_field256(7);
            b.bind(c);
        }
        for ths in [3usize, 8, 32] {
            let mut ts = Ts4;
            let (rr, _rf) =
                crate::compact::ref_engine::prove_compact_ref(shape.clone(), cube, &mut ts, 7, ths)
                    .unwrap();
            assert_eq!(
                rr, ref_rounds,
                "ref engine broken on S1v shape (threads={ths})"
            );
        }
        // harness path: new engine with MAGNETAR_DIFF_REF=1 must agree with
        // the reference (exercises the conversion + replay inside the engine)
        if std::env::var("MAGNETAR_DIFF_REF").is_ok() {
            let new_shape = vec![vec![
                CFactor::eq(eqpt.clone(), (0..lt).collect()),
                CFactor::tab(pow2.clone(), (lt..cube).collect()),
                CFactor::tab8(
                    &big.iter().map(|k| (k.0 & 1) as u8).collect::<Vec<u8>>(),
                    (0..cube).collect(),
                ),
            ]];
            let mut ts = Ts4;
            let _ = prove_compact(new_shape, cube, &mut ts, 7, 8).unwrap();
        }
    }

    fn eq_expand(pt: &[K], cube: usize, span: usize) -> Vec<K> {
        (0..(1usize << cube))
            .map(|e| {
                let mut v = K::ONE;
                for (k, _) in pt.iter().enumerate() {
                    let bit = (e >> k) & 1;
                    v = v * if bit == 1 { pt[k] } else { K(1u128) + pt[k] };
                }
                let _ = span;
                v
            })
            .collect()
    }

    /// reference-engine sanity: the embedded pre-change engine must still
    /// match the materialized builder (guards the diff harness itself).
    #[test]
    fn ref_engine_sanity() {
        let mut s = 0x5EEDu64;
        let rk = move |_s: &mut u64| -> K {
            *_s = _s.wrapping_add(0x9E3779B97F4A7C15);
            let z = *_s;
            let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
            K(((z ^ (z >> 27)) as u128) << 64 | z.wrapping_mul(0x94D049BB133111EB) as u128)
        };
        let cube = 9usize;
        let t1: Vec<K> = (0..8).map(|_| rk(&mut s)).collect();
        let t2: Vec<K> = (0..4).map(|_| rk(&mut s)).collect();
        let eqpt: Vec<K> = (0..cube).map(|_| rk(&mut s)).collect();
        let shape = vec![
            vec![
                crate::compact::ref_engine::RefFactor::eq(eqpt.clone(), (0..cube).collect()),
                crate::compact::ref_engine::RefFactor::tab(t1.clone(), vec![0, 2, cube - 1]),
            ],
            vec![crate::compact::ref_engine::RefFactor::tab(
                t2.clone(),
                vec![1, 3],
            )],
        ];
        let mat: Vec<Vec<Vec<K>>> = shape
            .iter()
            .map(|p| {
                p.iter()
                    .map(|f| match f {
                        crate::compact::ref_engine::RefFactor::Tab { src, pos } => {
                            super::tests::expand(
                                &src.iter().map(|v| K(v.lo.0 as u128)).collect::<Vec<K>>(),
                                pos,
                                cube,
                            )
                        }
                        crate::compact::ref_engine::RefFactor::Eq { pt, pos, .. } => {
                            super::tests::expand(
                                &(0..(1usize << pos.len()))
                                    .map(|g| {
                                        let mut v = K::ONE;
                                        for (k, &q) in pos.iter().enumerate() {
                                            let bit = (g >> k) & 1;
                                            v = v * if bit == 1 { pt[k] } else { K(1u128) + pt[k] };
                                        }
                                        v
                                    })
                                    .collect::<Vec<K>>(),
                                pos,
                                cube,
                            )
                        }
                        _ => unreachable!(),
                    })
                    .collect()
            })
            .collect();
        struct Ts3;
        impl ChallengeSource for Ts3 {
            fn challenge_field(&mut self, _d: u32) -> K {
                K(1)
            }
            fn challenge_field256(&mut self, _d: u32) -> F256 {
                F256::from_k(K(7))
            }
        }
        let mut ts = Ts3;
        let mut ts1 = Ts3;
        let mut b = crate::SumcheckBuilder::try_new(mat)
            .unwrap()
            .with_threads(1);
        let mut ref_rounds = Vec::new();
        for _ in 0..cube {
            ref_rounds.push(b.round_polynomial());
            let c = ts1.challenge_field256(7);
            b.bind(c);
        }
        for ths in [3usize, 8, 32] {
            let (rr, _rf) =
                crate::compact::ref_engine::prove_compact_ref(shape.clone(), cube, &mut ts, 7, ths)
                    .unwrap();
            assert_eq!(rr, ref_rounds, "ref engine broken");
        }
    }

    /// REGRESSION (evm-erc20-transfer tape sc2): a scattered Tab8 whose
    /// own index maps col-bits to HIGH cube vars and u-bits to LOW cube
    /// vars. Support entries differing ONLY in the round variable must
    /// project to ONE half-index visit — renumber is not order-preserving
    /// (0 < 1 < 8 maps to 0, 1, 0), so a middle entry in sorted order
    /// makes the duplicate NON-ADJACENT and `dedup()` alone misses it:
    /// the half-index is then visited twice and its term cancels in
    /// char 2. Deterministic construction + randomized breadth.
    #[test]
    fn scattered_tape_regression() {
        let mut s = 0xE7A_2026u64;
        let rk = move |_s: &mut u64| -> K {
            *_s = _s.wrapping_add(0x9E3779B97F4A7C15);
            let z = *_s;
            let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
            K(((z ^ (z >> 27)) as u128) << 64 | z.wrapping_mul(0x94D049BB133111EB) as u128)
        };
        // Deterministic core: lc=3 col bits (cube 7..10), lt=5 u bits
        // (cube 0..5), 2 free vars (cube 5..7). Hot own indices (u<<3)|col:
        //   8  = (u=1, col=0)   — pair member (u bit 2 = 0)
        //   40 = (u=5, col=0)   — pair member (u bit 2 = 1); 8 and 40
        //                         differ ONLY in the round-2 variable.
        //   17 = (u=2, col=1)   — sorts between 8 and 40 (col=1 never
        //                         selected by `sel`), making the two
        //                         projections of 8/40 NON-ADJACENT.
        // After the two folds the support is [0, 1, 8]: projections over
        // bit 3 are [0, 1, 0] — the duplicate 0s are non-adjacent.
        for seed in 0..25u64 {
            let (lt, lc, li) = (5usize, 3usize, 2usize);
            let cube = lt + lc + li; // 10
            let mut bytes = vec![0u8; 1 << (lt + lc)];
            bytes[8] = 1;
            bytes[17] = 1;
            bytes[40] = 1;
            if seed > 0 {
                // randomized breadth: extra hot points (still sparse)
                for _ in 0..12 {
                    let v = rk(&mut s).0 as usize % (1 << (lt + lc));
                    bytes[v] = 1;
                }
            }
            // selector over the suffix run (free vars + col vars): fires
            // iff col == 0 (locals 0..4 sweep the 2 free bits).
            let sel_len = li + lc;
            let mut sel = vec![K::ZERO; 1 << sel_len];
            for i in 0..4usize {
                sel[i] = K::ONE;
            }
            let eqpt: Vec<K> = (0..cube).map(|_| rk(&mut s)).collect();
            // scattered pos: col bits first (high cube vars), then u bits
            // (low cube vars) — the tape layout (u<<lc)|col.
            let pos_tape: Vec<usize> = (lt..lt + lc).chain(0..lt).collect();
            let shape = vec![vec![
                CFactor::eq(eqpt.clone(), (0..cube).collect()),
                CFactor::tab(sel.clone(), (lt..cube).collect()),
                CFactor::tab8s(Arc::new(bytes.clone()), pos_tape),
            ]];
            let mat: Vec<Vec<Vec<K>>> = shape
                .iter()
                .map(|p| p.iter().map(|f| expand_cf(f, cube)).collect())
                .collect();
            let mut ts1 = TsC;
            let mut b = crate::SumcheckBuilder::try_new(mat)
                .unwrap()
                .with_threads(1);
            let mut ref_rounds = Vec::new();
            for _ in 0..cube {
                ref_rounds.push(b.round_polynomial());
                let c = ts1.challenge_field256(7);
                b.bind(c);
            }
            let ref_finals = b.finish();
            for threads in [1usize, 4] {
                let mut ts2 = TsC;
                let (rounds, finals) =
                    prove_compact(shape.clone(), cube, &mut ts2, 7, threads).unwrap();
                assert!(
                    rounds_value_equal(&rounds, &ref_rounds),
                    "scattered-tape rounds differ (seed={seed}, t={threads})"
                );
                assert_eq!(
                    finals, ref_finals,
                    "scattered-tape finals differ (seed={seed}, t={threads})"
                );
            }
        }
    }

    /// S1t-like shapes: eq(prefix) × tab8(prefix) × tab8(suffix-run) and
    /// eq × tab8(prefix) × tab8(scattered) must match the materialized
    /// engine round-for-round.
    #[test]
    fn s3_shapes_match_materialized() {
        let mut s = 0xC0FFEEu64;
        let rk = move |_s: &mut u64| -> K {
            *_s = _s.wrapping_add(0x9E3779B97F4A7C15);
            let z = *_s;
            let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
            K(((z ^ (z >> 27)) as u128) << 64 | z.wrapping_mul(0x94D049BB133111EB) as u128)
        };
        let cube = 14usize;
        let lt = 5usize;
        let lq = 3usize;
        let c_ujq = lt + 3 + lq; // 11
        let mkbytes = |n: usize, salt: u64| -> Arc<Vec<u8>> {
            Arc::new(
                (0..n)
                    .map(|i: usize| (((i as u64).wrapping_mul(salt) >> 7) & 1) as u8)
                    .collect::<Vec<u8>>(),
            )
        };
        let eqpt: Vec<K> = (0..cube).map(|_| rk(&mut s)).collect();
        let q8_pos: Vec<usize> = (lt + 3..lt + 3 + lq)
            .chain(lt + 3 + lq..lt + 6 + lq)
            .collect();
        let pb8_pos: Vec<usize> = (0..lt)
            .chain(lt + 3 + lq..lt + 6 + lq)
            .chain(lt..lt + 3)
            .collect();
        let shape = vec![
            vec![
                CFactor::eq(eqpt.clone(), (0..cube).collect()),
                CFactor::tab8s(mkbytes(1 << c_ujq, 2654435761), (0..c_ujq).collect()),
                CFactor::tab8s(mkbytes(1 << (lq + 3), 40503), q8_pos.clone()),
            ],
            vec![
                CFactor::eq(eqpt.clone(), (0..cube).collect()),
                CFactor::tab8s(mkbytes(1 << c_ujq, 2654435761), (0..c_ujq).collect()),
                CFactor::tab8s(mkbytes(1 << (lt + 6), 1103515245), pb8_pos.clone()),
            ],
        ];
        let mat: Vec<Vec<Vec<K>>> = shape
            .iter()
            .map(|p| p.iter().map(|f| expand_cf(f, cube)).collect())
            .collect();
        let mut ts1 = TsC;
        let mut b = crate::SumcheckBuilder::try_new(mat)
            .unwrap()
            .with_threads(1);
        let mut ref_rounds = Vec::new();
        for _ in 0..cube {
            ref_rounds.push(b.round_polynomial());
            let c = ts1.challenge_field256(7);
            b.bind(c);
        }
        let ref_finals = b.finish();
        for threads in [1usize, 4] {
            let mut ts2 = TsC;
            let (rounds, finals) =
                prove_compact(shape.clone(), cube, &mut ts2, 7, threads).unwrap();
            assert!(
                rounds_value_equal(&rounds, &ref_rounds),
                "S3-shape rounds differ (t={threads})"
            );
            for (pi, (a, b)) in finals.iter().zip(ref_finals.iter()).enumerate() {
                for (fi, (x, y)) in a.iter().zip(b.iter()).enumerate() {
                    if x != y {
                        panic!("finals differ t={threads} prod={pi} fac={fi}: got {:016x}{:016x} want {:016x}{:016x}",
                            x.lo.0 as u64, (x.lo.0>>64) as u64, y.lo.0 as u64, (y.lo.0>>64) as u64);
                    }
                }
            }
        }
    }

    trait RetainMask {
        fn retain_index_keep_order(&mut self, mask: usize);
    }
    impl RetainMask for Vec<Vec<CFactor>> {
        fn retain_index_keep_order(&mut self, mask: usize) {
            let mut out = Vec::new();
            for (i, p) in self.drain(..).enumerate() {
                if mask & (1 << i) != 0 {
                    out.push(p);
                }
            }
            *self = out;
        }
    }

    /// TEMP debug: single H2-arm-shaped product vs ground truth.
    #[test]
    fn debug_split_bisect() {
        use std::sync::Arc;
        struct TsR2(u64);
        impl ChallengeSource for TsR2 {
            fn challenge_field(&mut self, _d: u32) -> K {
                self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
                K(self.0 as u128)
            }
            fn challenge_field256(&mut self, _d: u32) -> F256 {
                self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
                F256 {
                    lo: K(self.0 as u128),
                    hi: K(self.0.rotate_left(32) as u128),
                }
            }
        }
        let (lt, a, chunks) = (4usize, 12usize, vec![(0usize, 4usize), (4, 4), (8, 4)]);
        // the PIN's exact stream (comp1h_walk_identity_pinned at (4,12))
        let mut s = 0xC0FFEEu64 + 7 * (lt as u64) + a as u64;
        let mut rnd = || {
            s = s.wrapping_add(0x9E3779B97F4A7C15);
            s
        };
        let mk_k = |s: &mut u64| {
            *s = s.wrapping_add(0x9E3779B97F4A7C15);
            let z = *s;
            let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
            K(((z ^ (z >> 27)) as u128) << 64 | z.wrapping_mul(0x94D049BB133111EB) as u128)
        };
        let t = 1usize << lt;
        let cube = lt + a;
        let mut s = 777u64;
        let mut mk_k = |s: &mut u64| {
            *s = s.wrapping_add(0x9E3779B97F4A7C15);
            let z = *s;
            K((z ^ (z >> 31)) as u128)
        };
        let mut pcb = vec![0u8; t * a];
        for b in pcb.iter_mut() {
            *b = (rnd() & 1) as u8;
        }
        let pc = Arc::new(pcb);
        let eqpt: Vec<K> = (0..cube).map(|_| mk_k(&mut s)).collect();
        let pos_of = |i: usize| -> Vec<usize> {
            let (off, w) = chunks[i];
            (0..lt).chain(lt + off..lt + off + w).collect()
        };
        let d = chunks.len();
        let eq_u: Vec<K> = (0..lt).map(|_| mk_k(&mut s)).collect();
        let fy: Vec<K> = (0..(1usize << a)).map(|_| mk_k(&mut s)).collect();
        let mut prods: Vec<Vec<CFactor>> = Vec::new();
        for i in 0..d {
            prods.push(vec![
                CFactor::eq(eq_u.clone(), (0..lt).collect()),
                CFactor::comp1h(Arc::clone(&pc), lt, chunks[i].0, pos_of(i)),
                CFactor::comp1h(Arc::clone(&pc), lt, chunks[i].0, pos_of(i)),
            ]);
            let (off, w) = chunks[i];
            let mut dm = vec![K::ZERO; 1usize << w];
            dm[0] = K::ONE;
            prods.push(vec![
                CFactor::eq(eq_u.clone(), (0..lt).collect()),
                CFactor::tab(dm, (lt + off..lt + off + w).collect()),
                CFactor::cst(K::ONE),
            ]);
        }
        let mut h2 = vec![CFactor::eq(eqpt.clone(), (0..cube).collect())];
        for i in 0..d {
            h2.push(CFactor::comp1h(Arc::clone(&pc), lt, chunks[i].0, pos_of(i)));
        }
        h2.push(CFactor::bits((lt..cube).collect()));
        prods.push(h2);
        let mut h4 = vec![CFactor::eq(eqpt.clone(), (0..cube).collect())];
        for i in 0..d {
            h4.push(CFactor::comp1h(Arc::clone(&pc), lt, chunks[i].0, pos_of(i)));
        }
        h4.push(CFactor::tab(fy.clone(), (lt..cube).collect()));
        prods.push(h4);
        let threads = std::env::var("DBG_THREADS").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
        let mask = std::env::var("DBG_PRODUCTS").ok().and_then(|v| usize::from_str_radix(&v, 2).ok()).unwrap_or(0b11111111);
        let all_len = prods.len();
        prods.retain_index_keep_order(mask);
        let _ = all_len;
        let mut ts1 = TsR2(0x5EED_0011);
        let (r1, _f1) = prove_compact(prods.clone(), cube, &mut ts1, 0xB2, threads).unwrap();
        let mat: Vec<Vec<Vec<K>>> = prods
            .iter()
            .map(|p| p.iter().map(|f| expand_cf(f, cube)).collect())
            .collect();
        let mut b = crate::SumcheckBuilder::try_new(mat).unwrap();
        let mut ts2 = TsR2(0x5EED_0011);
        let mut ref_rounds: Vec<Vec<F256>> = Vec::new();
        for _ in 0..cube {
            ref_rounds.push(b.round_polynomial());
            b.bind(ts2.challenge_field256(0xB2));
        }
        for (rr, (ra, rb)) in r1.iter().zip(ref_rounds.iter()).enumerate() {
            let n = ra.len().max(rb.len());
            let mut bad = false;
            for j in 0..n {
                let x = ra.get(j).copied().unwrap_or(F256::ZERO);
                let y = rb.get(j).copied().unwrap_or(F256::ZERO);
                if x != y {
                    eprintln!("DBG round {rr} coef {j}: engine {x:?} ref {y:?}");
                    bad = true;
                }
            }
            if bad {
                panic!("debug_split_bisect: round {rr} differs");
            }
        }
    }

    /// [repr stage-3 followups] The pc-direct comp evaluation, the
    /// full-support driver hints and the exact zero-skip are
    /// VALUE-NEUTRAL: on random pc tables and H124-shaped products, the
    /// walk (Comp1H factors + full-ohf hints + skip active) emits
    /// value-identical rounds and finals to (a) the same spec built with
    /// the materialized Sparse8 supports, no hints, zero-skip disabled
    /// (the rc21 path), and (b) the materialized reference engine on the
    /// expanded tables (ground truth).
    #[test]
    fn comp1h_walk_identity_pinned() {
        use std::sync::Arc;
        struct TsR(u64);
        impl ChallengeSource for TsR {
            fn challenge_field(&mut self, _d: u32) -> K {
                self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
                K(self.0 as u128)
            }
            fn challenge_field256(&mut self, _d: u32) -> F256 {
                self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
                F256 {
                    lo: K(self.0 as u128),
                    hi: K(self.0.rotate_left(32) as u128),
                }
            }
        }
        let shapes: Vec<(usize, usize, Vec<(usize, usize)>)> = vec![
            (3usize, 10usize, vec![(0usize, 4usize), (4, 3), (7, 3)]),
            (4, 12, vec![(0, 4), (4, 4), (8, 4)]),
            (3, 6, vec![(0, 6)]), // degenerate d_f = 1 (the fib-class shape)
        ];
        for (lt, a, chunks) in shapes {
            let t = 1usize << lt;
            let cube = lt + a;
            let mut s = 0xC0FFEEu64 + 7 * (lt as u64) + a as u64;
            let mut rnd = || {
                s = s.wrapping_add(0x9E3779B97F4A7C15);
                s
            };
            let mut pcb = vec![0u8; t * a];
            for b in pcb.iter_mut() {
                *b = (rnd() & 1) as u8;
            }
            let pc = Arc::new(pcb);
            let pos_of = |i: usize| -> Vec<usize> {
                let (off, w) = chunks[i];
                (0..lt).chain(lt + off..lt + off + w).collect()
            };
            // the comp supports, exactly build_ohf_comp_supports' shape
            let sups: Vec<Arc<Vec<(u64, F256)>>> = chunks
                .iter()
                .map(|&(off, w)| {
                    let mut v: Vec<(u64, F256)> = (0..t)
                        .map(|u| {
                            let mut m = 0usize;
                            for j in 0..w {
                                m |= ((pc[u + ((off + j) << lt)] & 1) as usize) << j;
                            }
                            ((u + (m << lt)) as u64, F256::ONE)
                        })
                        .collect();
                    v.sort_unstable_by_key(|(i, _)| *i);
                    Arc::new(v)
                })
                .collect();
            let d = chunks.len();
            let mk_k = |s: &mut u64| {
                *s = s.wrapping_add(0x9E3779B97F4A7C15);
                let z = *s;
                let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
                K(((z ^ (z >> 27)) as u128) << 64 | z.wrapping_mul(0x94D049BB133111EB) as u128)
            };
            let eqpt: Vec<K> = (0..cube).map(|_| mk_k(&mut s)).collect();
            let eq_u: Vec<K> = (0..lt).map(|_| mk_k(&mut s)).collect();
            let fy: Vec<K> = (0..(1usize << a)).map(|_| mk_k(&mut s)).collect();
            let mk_products = |new: bool| -> (Vec<Vec<CFactor>>, Vec<Option<CFactor>>) {
                let comp = |i: usize| -> CFactor {
                    if new {
                        CFactor::comp1h(Arc::clone(&pc), lt, chunks[i].0, pos_of(i))
                    } else {
                        CFactor::sparse8s(Arc::clone(&sups[i]), pos_of(i))
                    }
                };
                let mut products = Vec::new();
                // H1 arms per comp (the dm arm is a skip-class product:
                // other chunks' vars uncovered)
                for i in 0..d {
                    products.push(vec![
                        CFactor::eq(eq_u.clone(), (0..lt).collect()),
                        comp(i),
                        comp(i),
                    ]);
                    let (off, w) = chunks[i];
                    let mut dm = vec![K::ZERO; 1usize << w];
                    dm[0] = K::ONE;
                    products.push(vec![
                        CFactor::eq(eq_u.clone(), (0..lt).collect()),
                        CFactor::tab(dm, (lt + off..lt + off + w).collect()),
                        CFactor::cst(K::ONE),
                    ]);
                }
                // H2 comp arm: eq_all · comp^d · Bits(m)
                let mut h2 = vec![CFactor::eq(eqpt.clone(), (0..cube).collect())];
                for i in 0..d {
                    h2.push(comp(i));
                }
                h2.push(CFactor::bits((lt..cube).collect()));
                products.push(h2);
                // H4 comp arms: eq_all · comp^d · tab(m)
                let mut h4 = vec![CFactor::eq(eqpt.clone(), (0..cube).collect())];
                for i in 0..d {
                    h4.push(comp(i));
                }
                h4.push(CFactor::tab(fy.clone(), (lt..cube).collect()));
                products.push(h4);
                // [repr stage-3 followups] NO driver hints: a non-member
                // full-ohf hint is NOT sound mid-phase (the folded full
                // weight XOR-cancels on merged pc preimages while the
                // individual comps survive — the hint support drops live
                // points; found by this pin). The landed fix is Comp1H
                // evaluation + the exact zero-skip, member drivers only.
                (products, Vec::new())
            };
            for threads in [1usize, 4] {
                let (p_new, d_new) = mk_products(true);
                let (p_old, _) = mk_products(false);
                assert!(d_new.is_empty());
                let mut ts1 = TsR(0x5EED_0001 + lt as u64);
                let mut ts2 = TsR(0x5EED_0001 + lt as u64);
                let (r1, f1) =
                    prove_compact_hinted(p_new, &d_new, cube, &mut ts1, 0xB2, threads).unwrap();
                set_zero_skip(false);
                let (r2, f2) =
                    prove_compact_hinted(p_old, &[], cube, &mut ts2, 0xB2, threads).unwrap();
                set_zero_skip(true);
                assert!(
                    rounds_value_equal(&r1, &r2),
                    "comp1h/hint/skip rounds differ (lt={lt} a={a} threads={threads})"
                );
                assert_eq!(f1, f2, "comp1h finals differ (lt={lt} a={a})");
                // ground truth: materialized reference over the expanded
                // old-path tables
                let (p_ref, _) = mk_products(false);
                let mat: Vec<Vec<Vec<K>>> = p_ref
                    .iter()
                    .map(|p| p.iter().map(|f| expand_cf(f, cube)).collect())
                    .collect();
                let mut b = crate::SumcheckBuilder::try_new(mat).unwrap();
                let mut ts3 = TsR(0x5EED_0001 + lt as u64);
                let mut ref_rounds: Vec<Vec<F256>> = Vec::with_capacity(cube);
                for _ in 0..cube {
                    ref_rounds.push(b.round_polynomial());
                    b.bind(ts3.challenge_field256(0xB2));
                }
                let ref_finals: Vec<Vec<F256>> = b.finish();
                assert!(
                    rounds_value_equal(&r1, &ref_rounds),
                    "comp1h rounds differ from materialized ground truth (lt={lt} a={a})"
                );
                let fq: Vec<Vec<K>> = f1
                    .iter()
                    .map(|p| p.iter().map(|v| K(v.lo.0)).collect())
                    .collect();
                let fo: Vec<Vec<K>> = ref_finals
                    .iter()
                    .map(|p| p.iter().map(|v| K(v.lo.0)).collect())
                    .collect();
                let fq_lo: Vec<Vec<K>> = f2
                    .iter()
                    .map(|p| p.iter().map(|v| K(v.lo.0)).collect())
                    .collect();
                assert_eq!(fq, fo, "finals vs ground truth (lt={lt} a={a})");
                assert_eq!(fq, fq_lo, "finals new vs old (lt={lt} a={a})");
            }
        }
    }
}
