#!/usr/bin/env python3
"""Run fresh native honest/adversarial probes and retain exact provenance."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import time


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", required=True)
    p.add_argument("--binary-source", required=True)
    args = p.parse_args()
    root = Path.cwd().resolve()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=False)
    binary = root / "target/release"
    guest = root / "guests/bin/fibonacci.elf"
    other = root / "guests/bin/stream-copy.elf"
    if not guest.exists():
        guest = root / "guests/fibonacci.elf"
        other = root / "guests/stream-copy.elf"
    seed = os.urandom(32)
    (out / "seed.bin").write_bytes(seed)
    results = []

    def run(name, argv, cwd=root, expected=0):
        argv = list(map(str, argv))
        start = time.monotonic_ns()
        with (out / (name + ".stdout")).open("wb") as stdout, (out / (name + ".stderr")).open("wb") as stderr:
            proc = subprocess.Popen(argv, cwd=cwd, stdout=stdout, stderr=stderr)
            _, status, usage = os.wait4(proc.pid, 0)
            proc.returncode = os.waitstatus_to_exitcode(status)
        row = dict(name=name, argv=argv, cwd=str(cwd), exit=proc.returncode,
                   elapsed_ns=time.monotonic_ns() - start, user_s=usage.ru_utime,
                   system_s=usage.ru_stime, peak_rss_kib=usage.ru_maxrss,
                   expected="zero" if expected == 0 else "nonzero")
        results.append(row)
        assert (proc.returncode == 0) == (expected == 0), row

    run("preprocess", [binary / "magnetar-preprocess", "--program", guest, "--vk", out / "vk.bin"])
    run("preprocess-other", [binary / "magnetar-preprocess", "--program", other, "--vk", out / "other-vk.bin"])
    run("prove", [binary / "magnetar-prove", "--program", guest, "--input", out / "seed.bin",
                  "--cycles", "4096", "--proof", out / "proof.bin", "--public", out / "public.json"])
    # The verifier cwd contains only receipts, keys, proof and public data.
    def verify_args(proof="proof.bin", public="public.json", vk="vk.bin"):
        return [binary / "magnetar-verify", "--vk", out / vk, "--cycles", "4096",
                "--proof", out / proof, "--public", out / public]
    run("honest-verify", verify_args(), out)
    proof = bytearray((out / "proof.bin").read_bytes())
    for i, offset in enumerate([0, len(proof) // 2, len(proof) - 1]):
        bad = proof.copy()
        bad[offset] ^= 1
        (out / "bad-proof.bin").write_bytes(bad)
        run("reject-proof-" + str(i), verify_args("bad-proof.bin"), out, 1)
    public = json.loads((out / "public.json").read_text())
    bad = dict(public)
    b = bytearray.fromhex(bad["output"])
    b[0] ^= 1
    bad["output"] = b.hex()
    (out / "bad-public.json").write_text(json.dumps(bad))
    run("reject-output", verify_args(public="bad-public.json"), out, 1)
    run("reject-cross-key", verify_args(vk="other-vk.bin"), out, 1)
    a, b, c, _ = [int.from_bytes(seed[i:i + 8], "little") for i in range(0, 32, 8)]
    x, y = b, c
    for _ in range(16 + (a & 31)):
        x, y = y, (x + y) % (1 << 64)
    assert public["input"] == seed.hex()
    assert public["output"] == x.to_bytes(8, "little").hex()
    assert (out / "vk.bin").stat().st_size <= 4096
    files = [guest, other, out / "seed.bin", out / "proof.bin", out / "vk.bin", out / "public.json"]
    files += [binary / s for s in ["magnetar-preprocess", "magnetar-prove", "magnetar-verify", "rvrun"]]
    summary = dict(status="NATIVE_PROBES_PASS", binary_source=args.binary_source,
                   git_head=subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
                   seed_hex=seed.hex(), hashes={str(f.relative_to(root)): digest(f) for f in files},
                   proof_bytes=len(proof), public=public, commands=results,
                   host=dict(platform=platform.platform(), machine=platform.machine(),
                             affinity=sorted(os.sched_getaffinity(0)),
                             cpuinfo=Path("/proc/cpuinfo").read_text(),
                             cgroup_cpu_max=Path("/sys/fs/cgroup/cpu.max").read_text(),
                             cgroup_memory_max=Path("/sys/fs/cgroup/memory.max").read_text()))
    (out / "receipt.json").write_text(json.dumps(summary, indent=2) + "\n")
    print("NATIVE_PROBES_PASS", out / "receipt.json")


if __name__ == "__main__":
    main()
