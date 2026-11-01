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
cargo = shutil.which("cargo") or "/opt/cache/cargo/bin/cargo"
if not Path(cargo).is_file():
    raise SystemExit("NATIVE_SUPPORT_BLOCKED: cargo missing")
env = dict(os.environ)
env.pop("RUSTC_WRAPPER", None)  # inherited sccache executable was absent
rows = []
for crate, pattern, label in [("mprove", "tape_", "tape"),
                               ("mhash", "transcript", "transcript"),
                               ("mpcs", "tensor_", "rs")]:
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
receipt = {"schema": "magnetar.native-support-a.v1", "protocol_source_commit": binding["source_commit"],
           "audit_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
           "cargo_version": subprocess.check_output([cargo, "--version"], text=True).strip(),
           "source_bindings_sha256": hashlib.sha256((ROOT / ledger.BINDINGS).read_bytes()).hexdigest(),
           "environment_adjustment": "RUSTC_WRAPPER removed because inherited sccache was absent",
           "checks": rows, "whole_system_bits": "UNKNOWN"}
(OUT / "native-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
print(f"NATIVE_SUPPORT_PASS: {sum(r['passed'] for r in rows)} tests; FULL_SYSTEM_OPEN")
