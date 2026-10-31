#!/usr/bin/env bash
# No credentials or global environment dump. No installation.
if ! command -v cargo >/dev/null; then
  audit_rust_bin=${AUDIT_RUST_BIN:-/nix/store/sk6q51mp2b04g21rdl00vfqcfwb7apip-rust-minimal-1.99.1/bin}
  export PATH="$audit_rust_bin:$PATH"
fi
unset RUSTC_WRAPPER
export MAGNETAR_THREADS=1 RAYON_NUM_THREADS=1 CARGO_BUILD_JOBS=2
