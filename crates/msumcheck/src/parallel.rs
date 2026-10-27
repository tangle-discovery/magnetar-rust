//! Deterministic parallel helpers for msumcheck (F256 tables).
//!
//! Parallelism contract (fixed chunk boundaries): work is partitioned into
//! chunks whose boundaries depend ONLY on (len, threads), never on scheduling.
//! Output slots are written by exactly one worker as a pure function of their
//! index, and all reductions are XORs (associative and commutative), so the
//! output is bit-identical for any thread count.

use mfield::tower256::F256;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

/// Run `f(i)` for every `i in 0..len` over at most `threads` scoped threads.
/// Chunk c covers `c*clen .. min((c+1)*clen, len)` with
/// `clen = ceil(len / threads)`. `f` must touch only slots owned by `i`
/// (e.g. write `out[i]`); then results are bit-identical regardless of the
/// number of threads.
pub fn par_for(len: usize, threads: usize, f: impl Fn(usize) + Sync) {
    if len == 0 {
        return;
    }
    let n = threads.max(1);
    if n == 1 || len == 1 {
        for i in 0..len {
            f(i);
        }
        return;
    }
    let clen = len.div_ceil(n);
    let nchunks = len.div_ceil(clen);
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..nchunks.min(n) {
            s.spawn(|| loop {
                let c = next.fetch_add(1, Ordering::Relaxed);
                if c >= nchunks {
                    break;
                }
                let start = c * clen;
                for i in start..(start + clen).min(len) {
                    f(i);
                }
            });
        }
    });
}

/// Shared chunk-exclusive primitive: partition `dst` into fixed chunks of
/// `ceil(dst.len() / threads)` and call `f(global_start_index, chunk)` exactly
/// once per chunk with exclusive access to that chunk. Fixed boundaries; each
/// output slot written by exactly one call.
pub(crate) fn par_fill(dst: &mut [F256], threads: usize, f: impl Fn(usize, &mut [F256]) + Sync) {
    if dst.is_empty() {
        return;
    }
    let n = threads.max(1);
    let clen = dst.len().div_ceil(n);
    if n == 1 || dst.len() <= clen {
        for (start, ch) in dst.chunks_mut(clen).enumerate() {
            let base = start * clen;
            f(base, ch);
        }
        return;
    }
    let chunks: Vec<(usize, &mut [F256])> = dst
        .chunks_mut(clen)
        .enumerate()
        .map(|(i, ch)| (i * clen, ch))
        .collect();
    let total = chunks.len();
    let queue = Mutex::new(chunks);
    let f = &f;
    std::thread::scope(|s| {
        for _ in 0..total.min(n) {
            s.spawn(|| loop {
                // Bind the popped item first: the MutexGuard temporary must
                // drop at the end of the `let` statement, NOT live through
                // `f(...)` (a match scrutinee would keep it locked and
                // serialize every chunk).
                let item = queue.lock().unwrap().pop();
                match item {
                    Some((base, ch)) => f(base, ch),
                    None => break,
                }
            });
        }
    });
}

/// Bind variable 0 of every F256 table in parallel, writing folded values
/// into the FIRST HALF of each table slice (a `&mut [F256]` cannot change
/// length; Vec owners truncate afterwards). Deterministic: slot `i` of the
/// output is the pure function `t[2i] + r*(t[2i] + t[2i+1])` of the input
/// slots.
pub fn par_bind_chunks(tables: &mut [&mut [F256]], r: F256, threads: usize) {
    let max_half = tables.iter().map(|t| t.len() / 2).max().unwrap_or(0);
    if max_half == 0 {
        return;
    }
    let mut scratch = vec![F256::ZERO; max_half];
    for t in tables.iter_mut() {
        let half = t.len() / 2;
        if half == 0 {
            continue;
        }
        {
            // Reads come from the original table, writes go to scratch
            // (in-place chunked folding would race across chunk boundaries).
            let src: &[F256] = &t[..];
            let dst = &mut scratch[..half];
            par_fill(dst, threads.max(1), |base, ch| {
                for (k, out) in ch.iter_mut().enumerate() {
                    let i = base + k;
                    let a = src[2 * i];
                    let b = src[2 * i + 1];
                    *out = a.add(r.mul(a.add(b)));
                }
            });
        }
        t[..half].copy_from_slice(&scratch[..half]);
    }
}
