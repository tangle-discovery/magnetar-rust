//! Diagnostic-only source-path accounting. Installed only by field_accounting.py.
//! Per-thread atomics avoid a contended global increment. Registry retains dead
//! threads; snapshots include Rayon, scoped std threads, and the CLI thread.
use std::cell::Cell;
use std::sync::{atomic::{AtomicBool, AtomicU64, Ordering}, Arc, Mutex, OnceLock};
use std::io::Write;

pub const NAMES: &[&str] = &[
    "f256_mul_calls", "f256_arg_zero", "f256_arg_one", "f256_both_k",
    "f256_mixed_k", "f256_full", "k_mul_calls", "k_inside_f256_mul",
    "k_arg_zero", "k_arg_one", "k_arg_other", "backend_pclmul_products",
    "backend_portable_products", "backend_pmull_products", "backend_inside_k_mul",
    "backend_arg_zero", "backend_arg_one", "backend_arg_other", "k_square_calls",
    "k_mul_x_calls", "k_pow_x_calls", "k_pow_x_unit_bypass", "f256_square_calls",
    "f256_mul_x_calls", "f256_mul_small_calls", "f256_small_zero_bypass",
    "f256_small_one_bypass", "f256_small_shift_add", "f256_small_generic",
    "addmul_slice_calls", "addmul_requested_elements", "addmul_zero_skipped_products",
    "bf_pair4_x86_calls", "bf_zero_twiddle_skipped_products", "bf_tail_one_add_only",
    "bf_tail_zero_copy_only", "arith_mul_calls", "arith_zero_bypass",
    "arith_unit_operand_generic", "arith_generic_products",
];
const N: usize = 40;
struct Counters([AtomicU64; N]);
static REGISTRY: OnceLock<Mutex<Vec<Arc<Counters>>>> = OnceLock::new();
static OVERFLOW: AtomicBool = AtomicBool::new(false);
thread_local! {
    static COUNTS: Arc<Counters> = {
        let c = Arc::new(Counters(std::array::from_fn(|_| AtomicU64::new(0))));
        REGISTRY.get_or_init(Default::default).lock().unwrap().push(c.clone());
        c
    };
    static F_DEPTH: Cell<u32> = const { Cell::new(0) };
    static K_DEPTH: Cell<u32> = const { Cell::new(0) };
}
fn add_atomic(a: &AtomicU64, n: u64) {
    if a.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |x| x.checked_add(n)).is_err() {
        OVERFLOW.store(true, Ordering::Relaxed);
    }
}
#[inline] fn add(i: usize, n: u64) { COUNTS.with(|c| add_atomic(&c.0[i], n)); }
pub struct FGuard;
impl Drop for FGuard { fn drop(&mut self) { F_DEPTH.with(|x| x.set(x.get()-1)); } }
pub struct KGuard;
impl Drop for KGuard { fn drop(&mut self) { K_DEPTH.with(|x| x.set(x.get()-1)); } }
#[inline]
pub fn f256_mul(a: super::tower256::F256, b: super::tower256::F256) -> FGuard {
    add(0, 1);
    let cls = if a.is_zero() || b.is_zero() {1}
        else if a == super::tower256::F256::ONE || b == super::tower256::F256::ONE {2}
        else if a.hi.0 == 0 && b.hi.0 == 0 {3}
        else if a.hi.0 == 0 || b.hi.0 == 0 {4} else {5};
    add(cls, 1);
    F_DEPTH.with(|x| x.set(x.get().checked_add(1).unwrap()));
    FGuard
}
#[inline]
pub fn k_mul(a: u128, b: u128) -> KGuard {
    add(6, 1);
    if F_DEPTH.with(|x| x.get() > 0) { add(7, 1); }
    add(if a == 0 || b == 0 {8} else if a == 1 || b == 1 {9} else {10}, 1);
    K_DEPTH.with(|x| x.set(x.get().checked_add(1).unwrap()));
    KGuard
}
#[inline]
pub fn backend(kind: usize, a: u128, b: u128) {
    add(11+kind, 1);
    if K_DEPTH.with(|x| x.get() > 0) { add(14, 1); }
    add(if a == 0 || b == 0 {15} else if a == 1 || b == 1 {16} else {17}, 1);
}
#[inline] pub fn k_square() { add(18, 1); }
#[inline] pub fn k_mul_x() { add(19, 1); }
#[inline] pub fn k_pow_x(j: u32) { add(20, 1); if j == 0 {add(21, 1);} }
#[inline] pub fn f256_square() { add(22, 1); }
#[inline] pub fn f256_mul_x() { add(23, 1); }
#[inline] pub fn f256_small(t: u64) {
    add(24, 1); add(match t {0=>25, 1=>26, 2..=7=>27, _=>28}, 1);
}
#[inline] pub fn addmul(s: u128, n: usize) {
    add(29, 1); add(30, n.try_into().unwrap());
    if s == 0 {add(31, n.try_into().unwrap());}
}
#[inline] pub fn bf_x86(w: [u128;4], tail: super::intrinsics::BfTail, stride: usize) {
    add(32, 1);
    add(33, (w.iter().filter(|&&x| x == 0).count() * stride).try_into().unwrap());
    match tail {
        super::intrinsics::BfTail::One => add(34, (4*stride).try_into().unwrap()),
        super::intrinsics::BfTail::Zero => add(35, (4*stride).try_into().unwrap()),
        _=>(),
    }
}
#[inline] pub fn arith_mul(a: u128, b: u128) {
    add(36, 1);
    if a == 0 || b == 0 {add(37, 1);}
    else {
        if a == 1 || b == 1 {add(38, 1);}
        add(39, 1);
    }
}

/// Call only at joined top-level boundaries or after the CLI finishes. Sum in
/// u128; any per-thread u64 overflow invalidates the complete measurement.
pub fn snapshot(label: &str) {
    let Some(path) = std::env::var_os("MAGNETAR_FIELD_COUNTS") else {return};
    let registry = REGISTRY.get_or_init(Default::default).lock().unwrap();
    let mut sum = [0u128; N];
    let mut thread_rows = Vec::new();
    for c in registry.iter() {
        let row: Vec<_> = c.0.iter().map(|v| v.load(Ordering::Relaxed)).collect();
        for (s, &v) in sum.iter_mut().zip(&row) { *s += v as u128; }
        thread_rows.push(row);
    }
    let counts = NAMES.iter().zip(sum).map(|(k,v)| format!("\"{k}\":{v}"))
        .collect::<Vec<_>>().join(",");
    let mut file = std::fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
    writeln!(file, "{{\"label\":\"{}\",\"overflow\":{},\"registered_threads\":{},\"counts\":{{{}}},\"thread_counts\":{:?}}}",
        label, OVERFLOW.load(Ordering::Relaxed), registry.len(), counts, thread_rows).unwrap();
}

/// Complete CLI scope, including preprocessing, self-verification and output.
pub struct CliGuard;
impl Drop for CliGuard { fn drop(&mut self) { snapshot("cli_exit"); } }

pub fn overflow_control() {
    let x = AtomicU64::new(u64::MAX);
    add_atomic(&x, 1);
    assert_eq!(x.load(Ordering::Relaxed), u64::MAX);
    assert!(OVERFLOW.load(Ordering::Relaxed));
}
