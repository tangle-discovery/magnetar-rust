#!/usr/bin/env python3
"""Rerun existing native support checks; this does not certify soundness."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "artifacts/noninteractive-a"
spec = importlib.util.spec_from_file_location("ledger_a", ROOT / "scripts/security-ledger-a.py")
ledger = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ledger)
binding = json.loads((ROOT / ledger.BINDINGS).read_text())
ledger.source_inputs(ROOT, binding)
cargo = shutil.which("cargo") or str(Path.home() / ".cargo/bin/cargo")
if not Path(cargo).is_file():
    raise SystemExit("NATIVE_SUPPORT_BLOCKED: cargo missing")
env = dict(os.environ)
env.pop("RUSTC_WRAPPER", None)  # inherited sccache executable was absent
rows = []
for crate, pattern, label in [("mprove", "tape_", "tape"),
                               ("mhash", "transcript", "transcript"),
                               ("mpcs", "tensor_", "rs"),
                               ("mpcs", "identity_", "pcs-identities"),
                               ("mpcs", "wrong_v_and_wrong_r_rejected", "pcs-rejection")]:
    argv = [cargo, "test", "--offline", "--locked", "-p", crate, "--lib", pattern, "--", "--nocapture"]
    run = subprocess.run(argv, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    log = OUT / f"native-{label}.log"
    log.write_bytes(run.stdout)
    result = re.findall(rb"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored", run.stdout)
    if run.returncode or len(result) != 1 or int(result[0][0]) == 0 or result[0][1:] != (b"0", b"0"):
        raise SystemExit(f"NATIVE_SUPPORT_REJECT: {label}, exit={run.returncode}; inspect {log}")
    rows.append({"argv": argv, "exit_code": run.returncode,
                 "passed": int(result[0][0]), "failed": 0, "ignored": 0,
                 "stdout_sha256": hashlib.sha256(run.stdout).hexdigest(),
                 "log": str(log.relative_to(ROOT))})
argv = [cargo, "run", "--offline", "--locked", "--manifest-path", "artifacts/noninteractive-a/anchor-check/Cargo.toml"]
run = subprocess.run(argv, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
log = OUT / "native-anchor.log"
log.write_bytes(run.stdout)
result = re.findall(rb"ANCHOR_EXTRACTOR_PASS: positive=(\d+); rejected=(\d+); full_source_integration=false; QROM_bound=UNKNOWN", run.stdout)
if run.returncode or len(result) != 1 or result[0] != (b"14", b"21"):
    raise SystemExit(f"NATIVE_ANCHOR_REJECT: exit={run.returncode}; inspect {log}")
costs = re.findall(rb"COST n=(\d+) mu=(\d+) nu=(\d+) levels=(\d+) current=(\d+) anchor_extra=(\d+) paper_delta=(-?\d+)", run.stdout)
expected = ledger.terminal_repair_costs(149, 3)
if len(costs) != len(expected):
    raise SystemExit("NATIVE_COST_REJECT: missing or extra schedules")
for values, row in zip(costs, expected):
    observed = list(map(int, values))
    want = [row["n"], *row["dims"][-1], len(row["dims"]), row["current_modeled_opening_bytes"],
            row["authenticated_table_extra_bytes"], row["paper_route_net_extra_bytes"]]
    if observed != want:
        raise SystemExit(f"NATIVE_COST_REJECT: n={row['n']}")
rows.append({"argv": argv, "exit_code": 0, "positive_cases": 14, "rejected_controls": 21,
             "cost_schedules_independently_compared": len(costs),
             "stdout_sha256": hashlib.sha256(run.stdout).hexdigest(), "log": str(log.relative_to(ROOT))})
receipt = {"schema": "magnetar.native-support-a.v2", "protocol_source_commit": binding["source_commit"],
           "audit_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
           "cargo_version": subprocess.check_output([cargo, "--version"], text=True).strip(),
           "source_bindings_sha256": hashlib.sha256((ROOT / ledger.BINDINGS).read_bytes()).hexdigest(),
           "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
           "ledger_script_sha256": hashlib.sha256((ROOT / "scripts/security-ledger-a.py").read_bytes()).hexdigest(),
           "environment_adjustment": "RUSTC_WRAPPER removed because inherited sccache was absent",
           "prototype_source_sha256": hashlib.sha256((OUT / "anchor-check/src/main.rs").read_bytes()).hexdigest(),
           "prototype_integration": False,
           "checks": rows, "whole_system_bits": "UNKNOWN"}
(OUT / "native-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
print(f"NATIVE_SUPPORT_PASS: {sum(r.get('passed', 0) for r in rows)} source tests; anchor positive=14 rejected=21; 31 byte schedules; FULL_SYSTEM_OPEN")
