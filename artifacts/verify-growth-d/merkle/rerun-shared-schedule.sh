#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
export MERKLE_GENERATOR=artifacts/verify-growth-d/merkle/generate-shared-schedule.py
export MERKLE_SOURCE=artifacts/verify-growth-d/merkle/experiments/shared-schedule/main.rs
export MERKLE_SOURCE_DIR=artifacts/verify-growth-d/merkle/experiments/shared-schedule
bash artifacts/verify-growth-d/merkle/rerun.sh "${1:-artifacts/verify-growth-d/merkle/rerun-shared-schedule}"
