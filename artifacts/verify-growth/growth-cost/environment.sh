#!/usr/bin/env bash
# Canonical minimal toolchain; system cargo/rustc are absent from base PATH.
export PATH=/opt/cache/cargo/bin:$PATH
export RUSTC_WRAPPER=
export RUSTUP_TOOLCHAIN=1.90.0
export MAGNETAR_THREADS=2
export RAYON_NUM_THREADS=2
export MAGNETAR_COMMIT_THREADS=2
