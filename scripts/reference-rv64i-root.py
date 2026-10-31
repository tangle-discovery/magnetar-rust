#!/usr/bin/env python3
"""Independently rerun the official-QEMU packet on fresh root-selected inputs.

The frozen referee stays unchanged. The corrected referee is an explicitly
identified comparison artifact; private-check interpreter agreement is unknown.
Run artifacts/reference-rv64i/provision.py once if local QEMU is absent.
"""
import argparse
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    source = repo / "artifacts/reference-rv64i"
    output = args.out.resolve()
    output.mkdir(parents=True, exist_ok=False)
    fixtures = json.loads((source / "fixtures.json").read_text())
    manifest = json.loads((repo / "magnetar.json").read_text())
    assert set(fixtures) == set(manifest["guests"])
    for guest, item in fixtures.items():
        actual = (repo / manifest["guests"][guest]).read_bytes()
        assert actual.hex() == item["elf_hex"], guest
        assert hashlib.sha256(actual).hexdigest() == item["elf_sha256"], guest
    for name in ["qemu_abi.py", "compare.py", "semantics.py", "audit.py", "fixtures.json"]:
        shutil.copyfile(source / name, output / name)
    for name in ["frozen", "corrected"]:
        shutil.copytree(source / name, output / name)
    (output / "tools").symlink_to(source / "tools", target_is_directory=True)
    seeds = json.loads((source / "seeds.json").read_text())
    for label in ["fresh0", "fresh1", "fresh2"]:
        seeds[label] = secrets.token_hex(32)
    (output / "seeds.json").write_text(json.dumps(seeds, indent=2) + "\n")
    for name in ["compare.py", "semantics.py", "audit.py"]:
        with (output / (name + ".log")).open("w") as log:
            subprocess.run([sys.executable, str(output / name)], cwd=output,
                           stdout=log, stderr=subprocess.STDOUT, check=True)
        print((output / (name + ".log")).read_text().splitlines()[-1], flush=True)
    receipt = {"root_source_commit": subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip(),
        "seeds": seeds, "manifest_guests": len(fixtures),
        "private_interpreter_agreement": "UNKNOWN", "hashes": {}}
    for name in ["seeds.json", "fixtures.json", "qemu_abi.py", "frozen/rvref.py",
                 "corrected/rvref.py", "run/results.json", "semantics-run/results.json"]:
        receipt["hashes"][name] = hashlib.sha256((output / name).read_bytes()).hexdigest()
    (receipt_file := output / "root-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print("ROOT_RV64I_REPLAY_PASS " + str(receipt_file), flush=True)


if __name__ == "__main__":
    main()
