#!/usr/bin/env python3
"""Audit native CLI cycle binding; these two calls are not a scaling benchmark."""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import resource
import shutil
import struct
import subprocess
import tempfile
import time


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(argv, cwd, env, timeout):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.perf_counter_ns()
    try:
        p = subprocess.run(argv, cwd=cwd, env=env, capture_output=True,
                           text=True, timeout=timeout)
        result = dict(returncode=p.returncode, stdout=p.stdout, stderr=p.stderr)
    except subprocess.TimeoutExpired as e:
        result = dict(returncode=None, error="timeout", stdout=str(e.stdout),
                      stderr=str(e.stderr))
    except OSError as e:
        result = dict(returncode=None, error=str(e), stdout="", stderr="")
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    result.update(argv=list(argv), cwd=str(cwd), wall_ms=(time.perf_counter_ns()-start)/1e6,
                  cpu_ms=1000*((after.ru_utime-before.ru_utime)
                               +(after.ru_stime-before.ru_stime)))
    return result


def read_optional(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verifier", type=Path, required=True)
    parser.add_argument("--vk", type=Path, required=True)
    parser.add_argument("--proof", type=Path, required=True)
    parser.add_argument("--public", type=Path, required=True)
    parser.add_argument("--cycles", type=int, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=60)
    args = parser.parse_args()
    if (not 1 <= args.cycles <= 0xffffffff or not math.isfinite(args.timeout)
            or args.timeout <= 0):
        parser.error("positive u32 cycles and positive timeout required")
    paths = {name: getattr(args, name).resolve()
             for name in ("verifier", "vk", "proof", "public")}
    header = paths["proof"].read_bytes()[:16]
    if len(header) != 16 or header[:4] != b"MAGP":
        parser.error("proof has no MAGP header")
    version, log_t, retired = struct.unpack("<III", header[4:16])
    if not 1 <= log_t < 32 or not 1 < retired <= 1 << log_t:
        parser.error("audit requires a nontrivial, in-range execution header")
    if paths["verifier"].read_bytes()[:4] != b"\x7fELF":
        parser.error("verifier must be a native ELF binary")
    if paths["vk"].stat().st_size > 4096:
        parser.error("verifying key exceeds 4096 bytes")
    public = json.loads(paths["public"].read_text())
    input_bytes = bytes.fromhex(public["input"])
    if len(input_bytes) != 32:
        parser.error("public input must contain 32 bytes")
    args.out = args.out.resolve()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.pop("MAGNETAR_VERIFY_REPEAT", None)
    env.pop("MAGNETAR_TIMING", None)
    repo = Path(__file__).resolve().parents[1]
    source = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo,
                            capture_output=True, text=True, check=True).stdout.strip()
    dirty = subprocess.run(["git", "status", "--porcelain"], cwd=repo,
                           capture_output=True, text=True, check=True).stdout
    receipt = dict(kind="cycle-binding-audit", source=source, dirty=dirty,
                   audit_script_sha256=sha(Path(__file__).resolve()),
                   input_sha256=hashlib.sha256(input_bytes).hexdigest(),
                   header=dict(version=version, log2_t=log_t, retired=retired),
                   artifacts={name: dict(path=str(path), sha256=sha(path),
                                         bytes=path.stat().st_size)
                              for name, path in paths.items()},
                   host=dict(hostname=platform.node(),
                             cpu_model=next((line.split(":", 1)[1].strip()
                                 for line in Path("/proc/cpuinfo").read_text().splitlines()
                                 if line.startswith("model name")), "UNKNOWN"),
                             affinity=sorted(os.sched_getaffinity(0)),
                             cpu_max=read_optional("/sys/fs/cgroup/cpu.max"),
                             cpuset=read_optional("/sys/fs/cgroup/cpuset.cpus.effective")),
                   env={name: env.get(name) for name in
                        ("MAGNETAR_THREADS", "RAYON_NUM_THREADS", "RUSTFLAGS")},
                   isolation="cwd contains only native verifier, vk, proof and public; "
                             "filesystem namespace is NOT jailed", calls=[])
    # Preserve the untouched artifacts and raw outputs; an interruption leaves
    # an inspectable partial receipt rather than deleting the experiment.
    cwd = Path(tempfile.mkdtemp(prefix="cycle-audit-", dir=args.out.parent))
    for name, path in paths.items():
        shutil.copy2(path, cwd/name)
    os.chmod(cwd/"verifier", 0o700)
    argv = [str(cwd/"verifier"), "--vk", "vk", "--cycles", str(args.cycles),
            "--proof", "proof", "--public", "public"]
    receipt["status"] = "UNKNOWN"

    def persist():
        args.out.write_text(json.dumps(receipt, indent=2, allow_nan=False)+"\n")

    persist()
    honest = run(argv, cwd, env, args.timeout)
    receipt["calls"].append(dict(label="honest", **honest))
    persist()
    if honest["returncode"] != 0:
        print("UNKNOWN honest baseline did not accept; inspect", args.out)
        return 2
    # A ceiling contract must reject a budget smaller than authenticated retired.
    argv[4] = str(retired-1)
    ceiling = run(argv, cwd, env, args.timeout)
    receipt["calls"].append(dict(label="below_retired", **ceiling))
    receipt["ceiling_violation_observed"] = ceiling["returncode"] == 0
    # The repository's older floor contract must reject requested N > proof T.
    argv[4] = str(min(0xffffffff, (1 << log_t)+1))
    floor = run(argv, cwd, env, args.timeout)
    receipt["calls"].append(dict(label="above_proof_T", **floor))
    receipt["floor_violation_observed"] = floor["returncode"] == 0
    receipt["status"] = ("FINDING" if receipt["ceiling_violation_observed"]
                         or receipt["floor_violation_observed"] else
                         "UNKNOWN" if any(x["returncode"] is None or x["returncode"] < 0
                                          for x in (ceiling, floor)) else "NO_ACCEPT_OBSERVED")
    persist()
    print(receipt["status"], "ceiling_accept=", receipt["ceiling_violation_observed"],
          "floor_accept=", receipt["floor_violation_observed"], args.out)
    return {"FINDING": 1, "UNKNOWN": 2, "NO_ACCEPT_OBSERVED": 0}[receipt["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
