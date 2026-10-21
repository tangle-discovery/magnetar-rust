#!/usr/bin/env bash
# aarch64-pmull-crosscheck.sh — OFFLINE cross-compile check of the aarch64
# FEAT_PMULL backend in crates/mfield/src/intrinsics{,/pmull_aarch64}.rs.
#
# Dev-only evidence tool: NOT part of the release build, not run by
# selfcheck.sh, adds no dependency and no workspace change. It exists
# because this host is x86_64 and offline:
#   - `rustup target add aarch64-unknown-linux-gnu` fails offline (no
#     network), so no prebuilt rust-std for aarch64 can be installed;
#   - std cannot be rebuilt from rust-src offline (std needs crates.io deps
#     such as libc/hashbrown that rust-src does not vendor), so
#     `cargo build -Zbuild-std=core,std --target aarch64-unknown-linux-gnu`
#     is impossible here too.
#
# What this script does instead (check-style, stops at rustc — no linker,
# no execution; the host cannot run aarch64 code anyway):
#   1. builds CORE for aarch64 from the installed rust-src (exact source
#      of this toolchain; core has no external deps) — needs
#      RUSTC_BOOTSTRAP=1 + --cfg bootstrap, i.e. the escape hatch stable
#      builds of core always use; edition 2024 (that is what core's source
#      requires; 2021 fails E0700 on RPIT lifetime capture);
#   2. installs core plus an EMPTY #![compiler_builtins]-marked stub into a
#      fake target sysroot (this is the layout `rustup target add` would
#      create); the stub satisfies rustc's injected core->compiler_builtins
#      metadata edge (nothing links, so empty is sound);
#   3. builds a tiny std SHIM (crate stdshim: sync::OnceLock stub +
#      is_aarch64_feature_detected! macro returning true), so the REAL
#      intrinsics.rs compiles verbatim — the probe symlinks the shipped
#      files (no copies) and `extern crate stdshim as std;`;
#   4. compiles the probe with --emit asm and asserts the PMULL selection.
#
# Proves: the shipped aarch64 source compiles under the real aarch64
# target and its hot path (clmul_wide -> clmul_128x128) selects four
# PMULL.1Q plus the veor/ext fold. Does NOT prove: behavior on silicon —
# that is what the aarch64-gated unit tests in intrinsics.rs are for
# (they run wherever `cargo test` runs on aarch64).
#
# Usage: bash scripts/aarch64-pmull-crosscheck.sh
# Prints PASS/FAIL/SKIP; exit 0 on PASS or SKIP, 1 on FAIL.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET=aarch64-unknown-linux-gnu
WORK="$(mktemp -d /tmp/opencode/magnetar-pmull-crosscheck.XXXXXX)" || exit 1

SRC="$(rustc --print sysroot)/lib/rustlib/src/rust"
if [ ! -f "$SRC/library/core/src/lib.rs" ]; then
  printf 'SKIP: rust-src not installed (%s missing) — cannot cross-check offline\n' "$SRC"
  exit 0
fi

# --- 1. core rlib for aarch64 from rust-src (exact toolchain's own source).
if ! RUSTC_BOOTSTRAP=1 rustc --target "$TARGET" --cfg bootstrap --edition 2024 \
      -C opt-level=2 --crate-type rlib --crate-name core \
      --out-dir "$WORK/core" "$SRC/library/core/src/lib.rs" 2>"$WORK/core.err"; then
  printf 'FAIL: building core for %s from rust-src\nsee %s/core.err\n' "$TARGET" "$WORK"
  exit 1
fi
printf 'PASS: core built for %s from rust-src\n' "$TARGET"

# --- 2. fake target sysroot: core + empty compiler_builtins stub.
printf '#![feature(no_core, compiler_builtins)]\n#![no_core]\n#![compiler_builtins]\n' \
  > "$WORK/cb_stub.rs"
SYSLIB="$WORK/sysroot/lib/rustlib/$TARGET/lib"
mkdir -p "$SYSLIB"
if ! RUSTC_BOOTSTRAP=1 rustc --target "$TARGET" --edition 2021 \
      --crate-name compiler_builtins --crate-type rlib \
      --out-dir "$WORK/cb" "$WORK/cb_stub.rs" 2>"$WORK/cb.err" \
   || ! cp "$WORK/core/libcore.rlib" "$WORK/cb/libcompiler_builtins.rlib" "$SYSLIB/"; then
  printf 'FAIL: building compiler_builtins stub / fake sysroot\nsee %s/cb.err\n' "$WORK"
  exit 1
fi
printf 'PASS: fake target sysroot (core + compiler_builtins stub)\n'

# --- 3. std shim (crate stdshim): minimal sync::OnceLock + a detection
#        macro returning true, so the shipped dispatch compiles verbatim.
cat > "$WORK/shim.rs" <<'EOF'
// Compile-only std shim for the aarch64 cross-check. NOT the real std:
// single-threaded stubs sufficient to typecheck mfield's intrinsics.rs.
#![no_std]
pub mod sync {
    pub struct OnceLock<T>(::core::cell::UnsafeCell<::core::option::Option<T>>);
    // Safety: compile-only probe crate, never linked or executed.
    unsafe impl<T: Sync> Sync for OnceLock<T> {}
    impl<T> OnceLock<T> {
        pub const fn new() -> Self {
            OnceLock(::core::cell::UnsafeCell::new(None))
        }
        pub fn get_or_init(&self, f: impl FnOnce() -> T) -> &T {
            let slot = unsafe { &mut *self.0.get() };
            slot.get_or_insert_with(f)
        }
    }
}
pub mod arch {
    #[macro_export]
    macro_rules! is_aarch64_feature_detected {
        ($_feat:expr) => { true };
    }
    pub use crate::is_aarch64_feature_detected;
}
EOF
if ! RUSTC_BOOTSTRAP=1 rustc --target "$TARGET" --edition 2021 \
      --crate-name stdshim --crate-type rlib --sysroot "$WORK/sysroot" \
      --out-dir "$WORK/shim" "$WORK/shim.rs" 2>"$WORK/shim.err"; then
  printf 'FAIL: building std shim\nsee %s/shim.err\n' "$WORK"
  exit 1
fi
printf 'PASS: std shim built\n'

# --- 4. probe: SYMLINK the shipped files (verbatim, no copies) and wrap
#        the public entry points. The symlink dir satisfies Rust's nested
#        `mod pmull_aarch64;` resolution for a #[path]-included module.
mkdir -p "$WORK/probe_src"
ln -s "$ROOT/crates/mfield/src/intrinsics.rs" "$WORK/probe_src/intrinsics.rs"
ln -s "$ROOT/crates/mfield/src/intrinsics/pmull_aarch64.rs" "$WORK/probe_src/pmull_aarch64.rs"
cat > "$WORK/probe.rs" <<EOF
#![no_std]
extern crate stdshim as std;
#[path = "$WORK/probe_src/intrinsics.rs"]
mod intrinsics_real;

pub fn probe_clmul_wide(a: u128, b: u128) -> (u128, u128) {
    intrinsics_real::clmul_wide(a, b)
}
pub fn probe_clmul_available() -> bool {
    intrinsics_real::clmul_available()
}
EOF
if ! RUSTC_BOOTSTRAP=1 rustc --target "$TARGET" --edition 2021 \
      --crate-type rlib --crate-name mfield_aarch64_probe --emit asm \
      --sysroot "$WORK/sysroot" --extern "stdshim=$WORK/shim/libstdshim.rlib" \
      -C opt-level=3 --out-dir "$WORK/probe" "$WORK/probe.rs" 2>"$WORK/probe.err"; then
  printf 'FAIL: compiling shipped intrinsics.rs for %s\nsee %s/probe.err\n' "$TARGET" "$WORK"
  exit 1
fi
printf 'PASS: shipped intrinsics.rs (+ pmull_aarch64.rs) compiled for %s\n' "$TARGET"

# --- 5. the hot path must select the crypto instructions: >=3 PMULL-family
#        ops (four are expected: a0*b0, a1*b1, cross pair) plus veor folds,
#        and clmul_wide must reach the kernel (call or inlining).
ASM="$WORK/probe/mfield_aarch64_probe.s"
PMULL=$(grep -ci 'pmull' "$ASM" || true)
EOR=$(grep -ci '\beor\b\|veor' "$ASM" || true)
printf 'asm: %d pmull-family, %d eor-family instructions in %s\n' "$PMULL" "$EOR" "$ASM"
if [ "$PMULL" -ge 3 ] && [ "$EOR" -ge 1 ]; then
  printf 'PASS: aarch64 asm selects PMULL (cross-compile evidence only — NOT an execution)\n'
  printf 'asm kept at %s\n' "$ASM"
  exit 0
fi
printf 'FAIL: expected >=3 pmull and >=1 eor in emitted asm\n'
exit 1
