#!/usr/bin/env python3
"""Run native proof CLIs and retain a source/input/binary-bound size receipt.

This is a development probe, not the independent acceptance gate. Elapsed
times include process startup and are single observations, not benchmark medians.
Use the same --seed and program bytes for before/after codec comparisons.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import time


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def text(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    ap.add_argument("--program", type=Path, required=True)
    ap.add_argument("--cross-program", type=Path, required=True)
    ap.add_argument("--cycles", type=int, required=True)
    ap.add_argument("--seed", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--fibonacci-reference", action="store_true")
    args = ap.parse_args()
    repo = args.repo.resolve()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    seed = args.seed.read_bytes() if args.seed else os.urandom(32)
    if len(seed) != 32 or args.cycles <= 0:
        ap.error("seed must be 32 bytes and cycles must be positive")
    (out / "seed.bin").write_bytes(seed)
    program, cross = args.program.resolve(), args.cross_program.resolve()
    if sha(program) == sha(cross):
        ap.error("cross-program must have different bytes")
    bins = {s: repo / "target/release" / ("magnetar-" + s)
            for s in ("preprocess", "prove", "verify")}
    git = lambda *argv: subprocess.check_output(
        ["git", "-C", str(repo), *argv], text=True).strip()
    cpu = text("/proc/cpuinfo") or ""
    cpu_model = next((s.split(":", 1)[1].strip() for s in cpu.splitlines()
                      if s.startswith("model name")), "UNKNOWN")
    receipt = {
        "kind": "development-probe", "status": "RUNNING", "source": git("rev-parse", "HEAD"),
        "branch": git("branch", "--show-current"), "git_status": git("status", "--porcelain"),
        "script_sha256": sha(__file__), "cargo_lock_sha256": sha(repo / "Cargo.lock"),
        "program": {"path": str(program), "sha256": sha(program)},
        "cross_program": {"path": str(cross), "sha256": sha(cross)},
        "seed_hex": seed.hex(), "seed_sha256": sha(out / "seed.bin"),
        "cycles_argument": args.cycles,
        "parameters_declared": json.loads((repo / "magnetar.json").read_text()),
        "composed_security_audit": "PENDING; parameters alone are not a certificate",
        "binary_sha256": {s: sha(p) for s, p in bins.items()},
        "hardware": {"uname": list(platform.uname()), "cpu_model": cpu_model,
                     "affinity": sorted(os.sched_getaffinity(0)),
                     "cpu_max": text("/sys/fs/cgroup/cpu.max"),
                     "memory_max": text("/sys/fs/cgroup/memory.max"),
                     "cpuset_effective": text("/sys/fs/cgroup/cpuset.cpus.effective")},
        "env_overrides": {k: v for k, v in os.environ.items()
                          if k.startswith(("MAGNETAR_", "RAYON_")) or k in ("RUSTFLAGS",)},
        "commands": [], "checks": [], "actual_cost": "UNKNOWN",
        "verifier_isolation": "separate directory; not an OS filesystem jail",
    }

    def save():
        (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")

    def run(name, argv, accepted=True, cwd=repo):
        started = time.monotonic()
        with (out / (name + ".log")).open("w") as log:
            p = subprocess.run([str(x) for x in argv], cwd=cwd, stdout=log, stderr=log)
        row = {"name": name, "argv": [str(x) for x in argv], "cwd": str(cwd),
               "returncode": p.returncode, "wall_seconds": time.monotonic() - started}
        receipt["commands"].append(row)
        passed = p.returncode == 0 if accepted else p.returncode > 0
        receipt["checks"].append({"name": name, "passed": passed})
        save()
        if not passed:
            raise RuntimeError(f"{name}: unexpected exit {p.returncode}")

    def verify(name, proof, public, key, accepted):
        run(name, [bins["verify"], "--vk", key, "--cycles", args.cycles,
                   "--proof", proof, "--public", public], accepted, out / "verify-only")

    try:
        save()
        run("preprocess", [bins["preprocess"], "--program", program, "--vk", out / "vk.bin"])
        vk = (out / "vk.bin").read_bytes()
        if not 0 < len(vk) <= 4096 or vk[:4] != b"MAGV" or not vk[10] & 1:
            raise RuntimeError("invalid or non-C3 verifying key")
        run("prove", [bins["prove"], "--program", program, "--input", out / "seed.bin",
                      "--cycles", args.cycles, "--proof", out / "proof.bin",
                      "--public", out / "public.json"])
        public = json.loads((out / "public.json").read_text())
        if public["input"] != seed.hex() or public["program"] != vk[11:43].hex():
            raise RuntimeError("public seed/program identity mismatch")
        if args.fibonacci_reference:
            a, b, c, _ = struct.unpack("<4Q", seed)
            x, y = b, c
            for _ in range(16 + (a & 31)):
                x, y = y, (x + y) % (1 << 64)
            if public["output"] != struct.pack("<Q", x).hex():
                raise RuntimeError("commission fibonacci reference mismatch")
            receipt["checks"].append({"name": "fibonacci-reference", "passed": True})
        proof = (out / "proof.bin").read_bytes()
        if len(proof) < 16 or proof[:4] != b"MAGP":
            raise RuntimeError("proof header missing")
        version, log_t, retired = struct.unpack_from("<3I", proof, 4)
        receipt.update({"proof_bytes": len(proof), "proof_sha256": sha(out / "proof.bin"),
                        "vk_bytes": len(vk), "vk_sha256": sha(out / "vk.bin"),
                        "proof_header": {"version": version, "log2_t": log_t,
                                         "retired_header": retired},
                        "public_sha256": sha(out / "public.json")})
        isolated = out / "verify-only"
        isolated.mkdir()
        for f in ("vk.bin", "proof.bin", "public.json"):
            shutil.copyfile(out / f, isolated / f)
        verify("honest", "proof.bin", "public.json", "vk.bin", True)
        mutations = {f"flip-{i}": proof[:i] + bytes([proof[i] ^ 1]) + proof[i + 1:]
                     for i in sorted({0, 4, 16, len(proof) // 2, len(proof) - 1})}
        mutations.update({"truncated": proof[:-1], "trailing": proof + b"\0"})
        for name, data in mutations.items():
            (isolated / "mutated.bin").write_bytes(data)
            verify(name, "mutated.bin", "public.json", "vk.bin", False)
        modified = dict(public)
        output = bytearray.fromhex(public["output"])
        if output:
            output[0] ^= 1
        else:
            output.append(1)
        modified["output"] = output.hex()
        (isolated / "bad-public.json").write_text(json.dumps(modified))
        verify("wrong-output", "proof.bin", "bad-public.json", "vk.bin", False)
        modified = dict(public)
        modified["input"] = bytes([seed[0] ^ 1]).hex() + seed[1:].hex()
        (isolated / "bad-public.json").write_text(json.dumps(modified))
        verify("wrong-input", "proof.bin", "bad-public.json", "vk.bin", False)
        run("preprocess-cross", [bins["preprocess"], "--program", cross,
                                 "--vk", isolated / "cross-vk.bin"])
        verify("cross-key", "proof.bin", "public.json", "cross-vk.bin", False)
        if receipt["binary_sha256"] != {s: sha(p) for s, p in bins.items()}:
            raise RuntimeError("binaries changed during probe")
        if receipt["source"] != git("rev-parse", "HEAD"):
            raise RuntimeError("source changed during probe")
        receipt["status"] = "PASS_DEVELOPMENT_PROBES"
    except Exception as exc:
        receipt.update({"status": "FAIL_OR_INCOMPLETE", "error": str(exc)})
        raise
    finally:
        save()
    print(f"PASS_DEVELOPMENT_PROBES proof_bytes={len(proof)} checks={len(receipt['checks'])}")


if __name__ == "__main__":
    main()
