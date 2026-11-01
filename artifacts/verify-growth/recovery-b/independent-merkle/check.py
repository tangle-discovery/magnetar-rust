#!/usr/bin/env python3
"""Independently reproduce the retained partial-schedule Merkle candidate.

This diagnoses a discrepancy between the operator handoff and the committed
ledger. It is not a new algorithm, proof acceptance or a 4096-budget pass.
"""
from pathlib import Path
import datetime
import hashlib
import json
import os
import platform
import secrets
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
REF = ROOT / "artifacts/reference-rv64i"
sys.path.insert(0, str(REF))
from qemu_abi import execute


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def reference(seed):
    value = hashlib.sha256(seed).digest()
    for level in range(2):
        sibling = hashlib.sha256(seed + bytes([level])).digest()
        value = hashlib.sha256(sibling + value if (seed[0] >> level) & 1
                               else value + sibling).digest()
    return value.hex()


def main():
    env = dict(os.environ, PATH="/opt/cache/cargo/bin:" + os.environ["PATH"])
    env.pop("RUSTC_WRAPPER", None)
    seed_file = HERE / "fresh-seeds.json"
    if not seed_file.exists():
        seeds = {"zero": bytes(32).hex(), "ff": (b"\xff" * 32).hex(),
                 "sequence": bytes(range(32)).hex()}
        for order in range(4):
            seed = bytearray(secrets.token_bytes(32))
            seed[0] = seed[0] & 252 | order
            seeds[f"fresh-order-{order}"] = seed.hex()
        seeds["boundary-msb"] = (b"\x80" + bytes(31)).hex()
        seed_file.write_text(json.dumps(seeds, indent=2) + "\n")
    seeds = json.loads(seed_file.read_text())
    source = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT,
                                     text=True).strip()
    report = {"utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "source": source, "host": platform.node(), "argv": sys.argv,
              "cgroup": {n: Path("/sys/fs/cgroup", n).read_text().strip()
                         for n in ["cpu.max", "memory.max", "cpuset.cpus.effective"]},
              "source_ref": subprocess.check_output(
                  ["git", "rev-parse", "580a3be"], cwd=ROOT, text=True).strip(),
              "commands": [], "rows": [], "hashes": {}, "complete": False,
              "scope": "independent retained candidate correctness/count diagnostic"}

    def save():
        (HERE / "receipt.json").write_text(json.dumps(report, indent=2) + "\n")

    def command(argv):
        p = subprocess.run(list(map(str, argv)), cwd=ROOT, env=env, text=True,
                           capture_output=True)
        row = {"argv": list(map(str, argv)), "cwd": str(ROOT),
               "exit_code": p.returncode, "stdout": p.stdout, "stderr": p.stderr}
        report["commands"].append(row)
        save()
        assert p.returncode == 0, row
        return p.stdout

    command(["rustc", "--version", "--verbose"])
    for route, retained in [("inherited", "sha256-merkle-path.elf"),
                            ("partial-shared", "built.elf")]:
        directory = HERE / route
        raw, built = directory / "rebuilt.raw.elf", directory / "rebuilt.elf"
        command(["rustc", "--edition", "2021", "-C", "opt-level=3", "-C",
                 "target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,+zbb,-zbb",
                 "-C", "panic=abort", "-C", "code-model=small", "--target",
                 "riscv64imac-unknown-none-elf", "-C",
                 "link-arg=-T" + str(ROOT / "guests/link.ld"), "-C",
                 "link-arg=--build-id=none", directory / "main.rs", "-o", raw])
        command([ROOT / "target/release/normalize", raw, built])
        assert built.read_bytes() == (directory / retained).read_bytes(), route
        for p in [built, directory / "main.rs", directory / retained]:
            report["hashes"][str(p.relative_to(ROOT))] = sha(p)
        for label, hexseed in seeds.items():
            expected = reference(bytes.fromhex(hexseed))
            full = json.loads(command([HERE / "native-run", built, hexseed, 1 << 20]))
            assert full["halted"] and full["output"] == expected and len(expected) == 64
            n = full["retired"]
            assert json.loads(command([HERE / "native-run", built, hexseed, n])) == full
            for bound in [n - 1, 4096]:
                short = json.loads(command([HERE / "native-run", built, hexseed, bound]))
                assert not short["halted"] and short["retired"] == bound
            transcript = HERE / f"qemu-{route}-{label}.jsonl"
            qemu = execute(built, bytes.fromhex(hexseed), transcript)
            # The adapter returns output bytes and ABI metadata; counts above
            # are measured by the production mvm helper, not inferred by QEMU.
            observed = qemu[0] if isinstance(qemu, tuple) else qemu
            if isinstance(observed, dict):
                observed = bytes.fromhex(observed["output_hex"])
            assert observed == bytes.fromhex(expected), (route, label, qemu)
            report["rows"].append({"route": route, "seed_label": label,
                                   "seed_hex": hexseed, "retired": n,
                                   "output": expected, "halted": True,
                                   "qemu_full_output": True,
                                   "budget_pass": n <= 4096,
                                   "qemu_transcript": str(transcript.relative_to(ROOT))})
            save()
            print(route, label, n, "NATIVE_QEMU_BOUNDARIES_PASS", flush=True)
    for p in [Path(__file__), HERE / "native-run.rs", HERE / "native-run",
              HERE / "common/mod.rs", seed_file, ROOT / "target/release/libmvm.rlib",
              REF / "qemu_abi.py"]:
        report["hashes"][str(p.relative_to(ROOT))] = sha(p)
    old = {r["seed_hex"]: r["retired"] for r in report["rows"] if r["route"] == "inherited"}
    savings = {old[r["seed_hex"]] - r["retired"] for r in report["rows"]
               if r["route"] == "partial-shared"}
    assert savings == {301}, savings
    report.update(complete=True, matched_instruction_savings=301,
                  budget_pass=False, proof_acceptance="UNRUN",
                  security_acceptance="OPEN")
    save()
    print("INDEPENDENT_MERKLE_PARTIAL_PASS savings=301 qemu=16 budget_pass=False")


if __name__ == "__main__":
    main()
