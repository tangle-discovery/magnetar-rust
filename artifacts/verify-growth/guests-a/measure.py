#!/usr/bin/env python3
"""Bind real guest outputs and retirement counts to independent RV64I/QEMU.

The 4096 ceiling is tested separately from full-output correctness. A generous
diagnostic budget is never reported as satisfying that ceiling.
"""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import platform
import secrets
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
REF = ROOT / "artifacts/reference-rv64i"
sys.path[:0] = [str(REF / "corrected"), str(REF / "frozen"), str(REF)]
from qemu_abi import elf, execute, engine_path, engine_env
from rvref import VM
from models import MODELS


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("stage")
    p.add_argument("--no-qemu", action="store_true")
    args = p.parse_args()
    dest = HERE / args.stage
    dest.mkdir(exist_ok=False)
    (dest / "logs").mkdir()
    seedsfile = HERE / "seeds.json"
    if not seedsfile.exists():
        seeds = {"zero": bytes(32).hex(), "ff": (b"\xff" * 32).hex(),
                 "seq": bytes(range(32)).hex()}
        for i in range(4):
            seed = bytearray(secrets.token_bytes(32))
            seed[0] = seed[0] & 252 | i
            seeds[f"fresh-order-{i}"] = seed.hex()
        seedsfile.write_text(json.dumps(seeds, indent=2) + "\n")
    seeds = json.loads(seedsfile.read_text())
    report = {"utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "argv": sys.argv, "cwd": str(Path.cwd()), "host": platform.node(),
              "platform": platform.platform(), "cpu": subprocess.check_output(["lscpu"], text=True),
              "source_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
              "source_status": subprocess.check_output(["git", "status", "--short"], cwd=ROOT, text=True),
              "cgroup": {n: Path("/sys/fs/cgroup", n).read_text().strip() for n in
                         ["cpu.max", "memory.max", "cpuset.cpus.effective"]},
              "hashes": {}, "rows": [], "scope": "guest execution only; no proof soundness claim"}
    paths = [Path(__file__), seedsfile, ROOT / "guests/build.sh", ROOT / "guests/link.ld",
             ROOT / "target/release/rvrun", REF / "qemu_abi.py", REF / "corrected/rvref.py",
             REF / "frozen/models.py", ROOT / "docs/sources/reference-vectors/fips.json"]
    if not args.no_qemu:
        paths.append(engine_path())
        report["qemu_version"] = subprocess.check_output([str(engine_path()), "--version"], env=engine_env(), text=True)
    for name in ["keccak-f1600", "sha256-merkle-path"]:
        src = ROOT / "guests/src" / name / "main.rs"
        guest = ROOT / "guests" / (name + ".elf")
        shutil.copyfile(src, dest / (name + ".rs"))
        shutil.copyfile(guest, dest / (name + ".elf"))
        paths += [src, guest]
        image, entry, segs = elf(guest)
        for label, seedhex in seeds.items():
            seed = bytes.fromhex(seedhex)
            expected = MODELS[name](seed)
            vm = VM(segs, entry, max_cycles=1 << 20)
            observed = vm.run(seed)
            limited = VM(segs, entry, max_cycles=4096)
            try:
                limited.run(seed)
                budget_error = None
            except Exception as e:
                budget_error = str(e)
            argv = [str(ROOT / "target/release/rvrun"), str(guest), seedhex, "--cycles", "1048576"]
            proc = subprocess.run(argv, capture_output=True, text=True, check=True)
            row = dict(guest=name, seed_label=label, seed_hex=seedhex,
                       elf_sha256=sha(guest), retired=vm.cycles, halted=vm.halted,
                       expected_hex=expected.hex(), observed_hex=observed.hex(),
                       within_4096=limited.halted and limited.cycles <= 4096,
                       budget_error=budget_error, rvrun_argv=argv,
                       rvrun_stdout=proc.stdout, rvrun_stderr=proc.stderr)
            row["rvrun_retired"] = int(proc.stderr.split("cycles: ")[-1])
            row["output_pass"] = observed == expected == bytes.fromhex(proc.stdout.strip())
            row["count_pass"] = vm.cycles == row["rvrun_retired"]
            if not args.no_qemu:
                qout, calls = execute(guest, seed, dest / "logs" / f"{name}.{label}.jsonl")
                row.update(qemu_output_hex=qout.hex(), qemu_ecalls=calls,
                           qemu_pass=qout == expected)
            report["rows"].append(row)
            (dest / "receipt.json").write_text(json.dumps(report, indent=2) + "\n")
            print(f"{name} {label} retired={vm.cycles} output={row['output_pass']} budget={row['within_4096']}", flush=True)
    report["hashes"] = {str(f.relative_to(ROOT)) if f.is_relative_to(ROOT) else str(f): sha(f) for f in paths}
    report["execution_pass"] = all(r["output_pass"] and r["count_pass"] and r.get("qemu_pass", True) for r in report["rows"])
    report["budget_pass"] = all(r["within_4096"] for r in report["rows"])
    (dest / "receipt.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"GUEST_EXECUTION_PASS={report['execution_pass']} GUEST_BUDGET_PASS={report['budget_pass']}")
    return 0 if report["execution_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
