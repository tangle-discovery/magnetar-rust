#!/usr/bin/env bash
# Local resumed mount. Do not overwrite the preserved incumbent environment.
export PATH=/home/agent/.cargo/bin:/opt/cache/cargo/bin:$PATH
export RUSTC_WRAPPER=
export RUSTUP_TOOLCHAIN=1.90.0
export MAGNETAR_THREADS=2
export RAYON_NUM_THREADS=2
export MAGNETAR_COMMIT_THREADS=2
