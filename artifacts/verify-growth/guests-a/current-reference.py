#!/usr/bin/env python3
"""Run the unchanged QEMU audit kit after exporting the current guest bytes.

The canonical root script intentionally refuses revised ELFs against inherited
fixtures. This exports a separate current-source packet, retaining that failure.
"""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
source = ROOT / "artifacts/reference-rv64i"
dest = HERE / "current-reference"
dest.mkdir(exist_ok=False)
for name in ["qemu_abi.py", "compare.py", "semantics.py", "audit.py"]:
    shutil.copyfile(source / name, dest / name)
for name in ["frozen", "corrected"]:
    shutil.copytree(source / name, dest / name, ignore=shutil.ignore_patterns("__pycache__"))
(dest / "tools").symlink_to(source / "tools", target_is_directory=True)
seeds = json.loads((HERE / "seeds.json").read_text())
(dest / "seeds.json").write_text(json.dumps(seeds, indent=2) + "\n")
manifest = json.loads((ROOT / "magnetar.json").read_text())
fixtures = json.loads((source / "fixtures.json").read_text())
changes = []
for name, path in manifest["guests"].items():
    data = (ROOT / path).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    old = fixtures[name]["elf_sha256"]
    fixtures[name].update(elf_hex=data.hex(), elf_sha256=digest)
    if old != digest:
        changes.append(dict(guest=name, old_sha256=old, current_sha256=digest))
(dest / "fixtures.json").write_text(json.dumps(fixtures, indent=2) + "\n")
report = dict(source_commit=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
              argv=sys.argv, fixture_changes=changes, commands=[])
for name in ["compare.py", "semantics.py", "audit.py"]:
    argv = [sys.executable, str(dest / name)]
    with (dest / (name + ".log")).open("w") as log:
        result = subprocess.run(argv, cwd=dest, stdout=log, stderr=subprocess.STDOUT)
    report["commands"].append(dict(argv=argv, exit=result.returncode))
    (dest / "receipt.json").write_text(json.dumps(report, indent=2) + "\n")
    print(name, result.returncode, flush=True)
    if result.returncode:
        raise SystemExit(result.returncode)
report["hashes"] = {str(p.relative_to(dest)): hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in dest.rglob("*") if p.is_file() and "tools" not in p.parts and p.name != "receipt.json"}
(dest / "receipt.json").write_text(json.dumps(report, indent=2) + "\n")
print("CURRENT_RV64I_PACKET_PASS")
