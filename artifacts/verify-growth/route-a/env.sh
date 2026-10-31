#!/usr/bin/env bash
# Provisioned Nix toolchain; inherited RUSTC_WRAPPER=sccache is unavailable.
export PATH=/nix/store/sk6q51mp2b04g21rdl00vfqcfwb7apip-rust-minimal-1.99.1/bin:$PATH
unset RUSTC_WRAPPER
export MAGNETAR_THREADS=1 RAYON_NUM_THREADS=1
