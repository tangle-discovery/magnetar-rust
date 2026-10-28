#!/usr/bin/env python3
"""Fail-closed key-only CLI audit and cold-process ladder; no stage is a gain.
Uses committed calibrated fibonacci-scale ELFs; missing rungs stay UNKNOWN.
Retains all native stdout/stderr, wall/CPU/RSS, hashes, proof/header identities.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import statistics
import struct
import subprocess
import time


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write(path, obj):
    path.write_text(json.dumps(obj, indent=2) + "\n")


def reader(samples):
    if len(samples) < 3:
        raise ValueError("fewer than three measured samples")
    for s in samples:
        if s["rc"] != 0 or "ACCEPT" not in s["stderr"]:
            raise ValueError("missing honest acceptance")
        for k in ("wall_ms", "cpu_ms"):
            if not isinstance(s.get(k), (float, int)) or not math.isfinite(s[k]) or s[k] <= 0:
                raise ValueError("missing finite positive measurement")
    return {k: statistics.median(s[k] for s in samples) for k in ("wall_ms", "cpu_ms")}


def canaries():
    good = [{"rc": 0, "stderr": "ACCEPT", "wall_ms": n, "cpu_ms": n} for n in (1, 2, 9, 10)]
    assert reader(good)["wall_ms"] == 5.5
    bad = [good[:2]]
    for k, value in [("wall_ms", None), ("cpu_ms", float("nan")), ("stderr", ""), ("rc", 1)]:
        b = [dict(s) for s in good]
        b[0][k] = value
        bad.append(b)
    for b in bad:
        try:
            reader(b)
        except (ValueError, KeyError):
            continue
        raise AssertionError("degraded reader input passed")
    print("reader canaries PASS", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--bins", type=Path)
    ap.add_argument("--points", type=int, nargs="+", default=list(range(12, 21)))
    ap.add_argument("--canaries-only", action="store_true")
    args = ap.parse_args()
    canaries()
    if args.canaries_only:
        return
    repo, out = args.repo.resolve(), args.out.resolve()
    bins = args.bins.resolve() if args.bins else repo / "target/release"
    out.mkdir(parents=True, exist_ok=True)
    affinity = sorted(os.sched_getaffinity(0))[:4]
    env = dict(os.environ, MAGNETAR_THREADS="4", RAYON_NUM_THREADS="4")
    for key in ("MAGNETAR_VERIFY_REPEAT", "MAGNETAR_TIMING", "MAGNETAR_PUBLIC_LAYOUT_PROFILE"):
        env.pop(key, None)
    def read(p):
        try: return Path(p).read_text()
        except OSError as e: return str(e)
    host = {"hostname": platform.node(), "uname": list(platform.uname()),
            "machine_id": read("/etc/machine-id"), "cpuinfo": read("/proc/cpuinfo"),
            "proc_status": read("/proc/self/status"), "cpuset": read("/sys/fs/cgroup/cpuset.cpus.effective"),
            "cpu_max": read("/sys/fs/cgroup/cpu.max"), "cpu_stat": read("/sys/fs/cgroup/cpu.stat"),
            "affinity": affinity, "threads": 4, "native_threads_evidence": "per-stage process CPU; thread-count sampler pending",
            "source": subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip(),
            "dirty": subprocess.check_output(["git", "-C", str(repo), "status", "--porcelain"], text=True),
            "manifest_sha256": sha(repo / "magnetar.json"), "cargo_config_sha256": sha(repo / ".cargo/config.toml"),
            "binaries": {n: {"sha256": sha(bins/n), "elf_machine": struct.unpack_from("<H", (bins/n).read_bytes(), 18)[0]}
                         for n in ("magnetar-preprocess", "magnetar-prove", "magnetar-verify")}}
    write(out/"host.json", host)
    seed = hashlib.sha256(b"public-layout-independent-source-audit-20261028").digest()
    records = []
    def run(label, argv, cwd, extra=None):
        argv = [str(v) for v in argv]
        stdout, stderr = out/(label+".stdout"), out/(label+".stderr")
        start = time.monotonic_ns()
        with stdout.open("wb") as so, stderr.open("wb") as se:
            p = subprocess.Popen(["taskset", "-c", ",".join(map(str, affinity)), *argv],
                                 cwd=cwd, env=env | (extra or {}), stdout=so, stderr=se)
            peak_threads = 0
            thread_affinity = {}
            while True:
                try:
                    tids = list(Path(f"/proc/{p.pid}/task").iterdir())
                    peak_threads = max(peak_threads, len(tids))
                    if len(tids) > len(thread_affinity):
                        thread_affinity = {t.name: sorted(os.sched_getaffinity(int(t.name))) for t in tids}
                except (FileNotFoundError, ProcessLookupError):
                    pass
                waited, status, ru = os.wait4(p.pid, os.WNOHANG)
                if waited:
                    break
                time.sleep(0.001)
            p.returncode = os.waitstatus_to_exitcode(status)
        r = {"argv": argv, "cwd": str(cwd), "rc": p.returncode,
             "wall_ms": (time.monotonic_ns()-start)/1e6,
             "cpu_ms": (ru.ru_utime+ru.ru_stime)*1000, "maxrss_KiB": ru.ru_maxrss,
             "sampled_peak_threads": peak_threads, "sampled_thread_affinities": thread_affinity,
             "stdout_path": str(stdout), "stderr_path": str(stderr), "stderr": stderr.read_text(errors="replace")}
        records.append(r)
        write(out/"native.json", records)
        return r
    other = out/"cross.vk.bin"
    assert run("cross-preprocess", [bins/"magnetar-preprocess", "--program", repo/"guests/hot-cell-increment.elf", "--vk", other], out)["rc"] == 0
    rows = []
    for k in args.points:
        row = {"requested_e": k, "status": "UNKNOWN"}
        rows.append(row)
        write(out/"summary.json", rows)
        elf = repo/f"guests/scale/bin/fibonacci-scale.e{k}.elf"
        if not elf.exists():
            row["reason"] = f"missing artifact: {elf}; next independent check: build this committed source with guests/scale/build.sh --points '{k}' --shapes fibonacci-scale"
            write(out/"summary.json", rows)
            continue
        jail = out/f"e{k}"
        jail.mkdir(exist_ok=True)
        inp = jail/"input.bin"
        inp.write_bytes(seed)
        shutil.copy2(elf, out/f"fibonacci-scale.e{k}.elf")
        vk, proof, public = (jail/n for n in ("vk.bin", "proof.bin", "public.json"))
        pre = run(f"e{k}-preprocess", [bins/"magnetar-preprocess", "--program", elf, "--vk", vk], out)
        assert pre["rc"] == 0 and vk.stat().st_size <= 4096
        pr = run(f"e{k}-prove", [bins/"magnetar-prove", "--program", elf, "--input", inp,
                 "--cycles", 1<<k, "--proof", proof, "--public", public], out)
        if pr["rc"] != 0:
            row["reason"] = f"prove rc={pr['rc']}; see {pr['stderr_path']}"
            write(out/"summary.json", rows)
            continue
        pb = proof.read_bytes()
        assert pb[:4] == b"MAGP"
        log_t, retired = struct.unpack_from("<II", pb, 8)
        row.update(log_t=log_t, retired=retired, proof_B=len(pb), output_B=len(bytes.fromhex(json.loads(public.read_text())["output"])),
                   identities={str(p.name): sha(p) for p in (elf, inp, vk, proof, public)})
        base = [bins/"magnetar-verify", "--vk", "vk.bin", "--cycles", 1<<k, "--proof", "proof.bin", "--public", "public.json"]
        assert not list(jail.glob("*.elf"))
        assert run(f"e{k}-honest", base, jail)["rc"] == 0
        # Retained selfcheck coverage: 17 regularly spaced byte flips, plus last byte.
        positions = sorted(set(range(0, len(pb), max(len(pb)//16, 1))) | {len(pb)-1})
        for pos in positions:
            bad = bytearray(pb); bad[pos] ^= 1
            (jail/"flipped.bin").write_bytes(bad)
            argv = list(base); argv[6] = "flipped.bin"
            assert run(f"e{k}-flip-{pos}", argv, jail)["rc"] != 0, f"accepted byte flip {pos}"
        badpub = json.loads(public.read_text())
        ob = bytearray.fromhex(badpub["output"])
        assert ob, "wrong-output probe needs nonempty output"
        ob[0] ^= 1; badpub["output"] = ob.hex()
        write(jail/"wrong-output.json", badpub)
        argv = list(base); argv[8] = "wrong-output.json"
        assert run(f"e{k}-wrong-output", argv, jail)["rc"] != 0
        argv = list(base); argv[2] = str(other)
        assert run(f"e{k}-cross-key", argv, jail)["rc"] != 0
        # Also bypass the superficial public program-string mismatch. This
        # requires rejection through the other key's actual cryptographic data.
        crosspub = json.loads(public.read_text())
        crosspub["program"] = other.read_bytes()[11:43].hex()
        write(jail/"cross-public.json", crosspub)
        argv[8] = "cross-public.json"
        assert run(f"e{k}-cross-key-relabelled", argv, jail)["rc"] != 0
        # Full CLI wall/CPU: separate warmup, then three measured processes.
        assert run(f"e{k}-warmup", base, jail)["rc"] == 0
        samples = [run(f"e{k}-timed-{i}", base, jail) for i in range(3)]
        row.update(reader(samples), honest=True, rejection={"byte_flip_positions": positions, "wrong_output": True, "cross_key": True},
                   status="MEASURED" if log_t == k else "TRACE_MISMATCH")
        profile = run(f"e{k}-profile", base, jail, {"MAGNETAR_PUBLIC_LAYOUT_PROFILE": "1", "MAGNETAR_VERIFY_REPEAT": "4"})
        assert profile["rc"] == 0 and profile["stderr"].count(" ms ACCEPT") == 4
        write(out/"summary.json", rows)
        print(json.dumps(row), flush=True)
    print("ladder complete; missing rungs remain UNKNOWN", flush=True)


if __name__ == "__main__":
    main()
