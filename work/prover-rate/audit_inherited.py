#!/usr/bin/env python3
"""Recompute inherited arithmetic; this is not a fresh performance measurement."""
import csv
import json
import pathlib
import subprocess

root = pathlib.Path(__file__).resolve().parents[2]
rows = list(csv.DictReader((root / "benches/after-vsouter/stages.csv").open()))
print(rows[0].keys())
# Read positionally because this inherited CSV's label uses log2T notation.
with (root / "benches/after-vsouter/stages.csv").open() as f:
    values = {int(p[1]): float(p[3]) for p in csv.reader(f)
              if len(p) == 4 and p[0] == "verify-scale" and p[2] == "vs:outer"}
report = {
    "kind": "inherited-evidence-audit", "new_measurement": False,
    "source_sha": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
    "rc3": "112c26573e242ca91f60ab1f885e1ca956c6faac",
    "rc3_cargo_toml": subprocess.check_output(["git", "show", "112c26573e242ca91f60ab1f885e1ca956c6faac:Cargo.toml"], cwd=root, text=True),
    "historical_actual_build_flags": "UNKNOWN; configured source opt-level3 established",
    "vs_outer_s": values,
    "step_ratio_14_to_16": values[16] / values[14],
    "geometric_ratio_per_doubling": (values[16] / values[14]) ** 0.5,
    "dispute_c309bb08b9af": "OPEN",
    "rc125_e21_cycles_per_s": 2**21 / 2341.4,
    "rc2_e20_inherited_wall_s": 1127.955,
    "rc2_e20_cycles_per_s": 2**20 / 1127.955,
    "rc2_ratio_to_fibonacci_e20_7_54M": 7.54e6 * 1127.955 / 2**20,
    "rc2_ratio_to_headline_floor_7_2M": 7.2e6 * 1127.955 / 2**20,
    "scope": "Inherited CLI wall includes more than Table3 proof generation; hardware differs. Ratios describe raw observations only.",
}
out = root / "work/prover-rate/artifacts/inherited-audit.json"
out.write_text(json.dumps(report, indent=2) + "\n")
print("INHERITED_ARITHMETIC", json.dumps({k: v for k, v in report.items() if k != "rc3_cargo_toml"}))
