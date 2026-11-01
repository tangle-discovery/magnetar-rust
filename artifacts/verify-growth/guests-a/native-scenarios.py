#!/usr/bin/env python3
"""Production mvm halt/count boundaries on baseline and candidate ELFs."""
from pathlib import Path
import hashlib
import json
import platform
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
rows = []
for name in ["keccak-f1600", "sha256-merkle-path"]:
    for version, folder in [("baseline", HERE / "baseline"), ("candidate", ROOT / "guests")]:
        elf = folder / (name + ".elf")
        for label, seed in json.loads((HERE / "seeds.json").read_text()).items():
            def run(budget):
                argv = [str(ROOT / "target/guests-a-native-run"), str(elf), seed, str(budget)]
                p = subprocess.run(argv, text=True, capture_output=True, check=True)
                row = dict(version=version, guest=name, seed_label=label, seed_hex=seed,
                           elf_sha256=hashlib.sha256(elf.read_bytes()).hexdigest(), argv=argv,
                           result=json.loads(p.stdout))
                rows.append(row)
                return row["result"]
            full = run(1 << 20)
            assert full["halted"]
            n = full["retired"]
            assert run(n) == full
            assert not run(n-1)["halted"]
            limited = run(4096)
            assert limited["halted"] == (n <= 4096)
            print(version, name, label, n, "BOUNDARIES_PASS", flush=True)
report = dict(source_commit=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
              host=platform.node(), argv=sys.argv, rows=rows,
              runner_sha256=hashlib.sha256((ROOT / "target/guests-a-native-run").read_bytes()).hexdigest(),
              library_sha256=hashlib.sha256((ROOT / "target/release/libmvm.rlib").read_bytes()).hexdigest(),
              scope="halt boundary and guest output only; no proof soundness conclusion")
(HERE / "native-scenarios.json").write_text(json.dumps(report, indent=2) + "\n")
print("NATIVE_GUEST_BOUNDARIES_PASS")
