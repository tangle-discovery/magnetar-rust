#!/usr/bin/env python3
"""Run source-bound native controls; save exact inputs, argv, hashes and wait4 data."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import time


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def capture(argv, cwd):
    return subprocess.check_output(argv, cwd=cwd, text=True).strip()


def run(argv, log, cwd, env):
    start = time.monotonic()
    with open(log, "wb") as stream:
        process = subprocess.Popen(argv, cwd=cwd, env=env, stdout=stream, stderr=stream)
        _, status, usage = os.wait4(process.pid, 0)
        process.returncode = os.waitstatus_to_exitcode(status)
    return dict(argv=list(map(str, argv)), exit=process.returncode,
                wall_s=time.monotonic() - start, cpu_s=usage.ru_utime + usage.ru_stime,
                maxrss_kib=usage.ru_maxrss, log=str(log))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", default=".")
    parser.add_argument("--bin", default="target/release")
    parser.add_argument("--out", required=True)
    parser.add_argument("--guest", default="guests/fibonacci.elf")
    parser.add_argument("--other-guest", default="guests/hot-cell-increment.elf")
    parser.add_argument("--cycles", type=int, default=8192)
    args = parser.parse_args()
    root = Path(args.repo).resolve()
    binary = (root / args.bin).resolve()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    seed = out / "seed.bin"
    seed.write_bytes(bytes(range(32)))
    guest = root / args.guest
    other_guest = root / args.other_guest
    env = dict(os.environ, MAGNETAR_THREADS="8", RAYON_NUM_THREADS="8")
    vk, proof, public = [out / x for x in ("vk.bin", "proof.bin", "public.json")]
    records = {}

    def call(name, argv):
        records[name] = run(list(map(str, argv)), out / (name + ".log"), root, env)
        return records[name]["exit"]

    pp, prover, verifier = [binary / ("magnetar-" + x) for x in ("preprocess", "prove", "verify")]
    assert call("preprocess", [pp, "--program", guest, "--vk", vk]) == 0
    assert call("prove", [prover, "--program", guest, "--input", seed, "--cycles", args.cycles,
                          "--proof", proof, "--public", public]) == 0
    header = proof.read_bytes()[:16]
    assert header[:4] == b"MAGP" and len(header) == 16
    version, log_t, retired = struct.unpack_from("<III", header, 4)
    assert version == 1 and log_t <= 24 and retired <= args.cycles

    def verify_args(key=vk, pf=proof, instance=public, cycles=args.cycles):
        return [verifier, "--vk", key, "--proof", pf, "--public", instance, "--cycles", cycles]

    assert call("honest", verify_args()) == 0
    # The verifier is run from a directory containing only key/proof/public.
    # This does not claim OS-level access denial to the original program.
    isolated = out / "program-free"
    isolated.mkdir(exist_ok=True)
    for path in (vk, proof, public):
        (isolated / path.name).write_bytes(path.read_bytes())
    records["program_free_directory"] = run(
        list(map(str, verify_args(isolated / vk.name, isolated / proof.name, isolated / public.name))),
        out / "program-free.log", isolated, env)
    assert records["program_free_directory"]["exit"] == 0

    changed_proof = out / "proof.changed.bin"
    content = bytearray(proof.read_bytes())
    content[len(content) // 2] ^= 1
    changed_proof.write_bytes(content)
    assert call("modified_proof", verify_args(pf=changed_proof)) != 0
    changed_public = out / "public.changed.json"
    instance = json.loads(public.read_text())
    output = bytearray.fromhex(instance["output"])
    assert output, "control guest must emit output"
    output[0] ^= 1
    instance["output"] = output.hex()
    changed_public.write_text(json.dumps(instance) + "\n")
    assert call("modified_output", verify_args(instance=changed_public)) != 0
    other_vk = out / "vk.other.bin"
    assert call("other_preprocess", [pp, "--program", other_guest, "--vk", other_vk]) == 0
    assert call("modified_key", verify_args(key=other_vk)) != 0
    assert call("modified_request", verify_args(cycles=args.cycles + 1)) != 0

    files = [guest, other_guest, seed, vk, proof, public, other_vk, changed_proof, changed_public,
             pp, prover, verifier]
    cgroup = {}
    for name in ("cpu.max", "cpuset.cpus.effective", "memory.max"):
        path = Path("/sys/fs/cgroup") / name
        cgroup[name] = path.read_text().strip() if path.exists() else "UNKNOWN"
    report = dict(
        kind="evidence", source_commit=capture(["git", "rev-parse", "HEAD"], root),
        source_status=capture(["git", "status", "--porcelain", "--untracked-files=no"], root),
        crates_tree=capture(["git", "rev-parse", "HEAD:crates"], root),
        compiler=capture(["rustc", "-Vv"], root),
        cargo=capture(["cargo", "--version"], root),
        host=dict(node=platform.node(), uname=list(platform.uname()),
                  cpu=Path("/proc/cpuinfo").read_text().split("model name", 1)[-1].splitlines()[0],
                  cgroup=cgroup, affinity=sorted(os.sched_getaffinity(0))),
        controls=records, seed_hex=seed.read_bytes().hex(), requested_cycles=args.cycles,
        trace_header=dict(proof_version=version, log2_t=log_t, padded_rows=1 << log_t, retired=retired),
        files={str(path): dict(bytes=path.stat().st_size, sha256=sha(path)) for path in files},
        threads={key: env[key] for key in ("MAGNETAR_THREADS", "RAYON_NUM_THREADS")},
        CPU_us_per_cycle="UNKNOWN", whole_budget_us=1.6666667, security="conditional")
    (out / "native.json").write_text(json.dumps(report, indent=2) + "\n")
    print("NATIVE_CONTROLS_PASS honest+program-free-directory; modified proof/output/key/request rejected")


if __name__ == "__main__":
    main()
