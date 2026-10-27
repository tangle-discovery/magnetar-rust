#!/usr/bin/env python3
"""Independent native work-unit/resource receipt; no timing-derived op counts.

Run from the repository root. Each output directory owns one immutable case.
--mode cli also runs fresh honest, wrong-output, byte-flip and cross-key probes.
No claimed performance comparison or full-gate verdict is generated here.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess
import time


def sha(path):
    return hashlib.file_digest(open(path, "rb"), "sha256").hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--elf", type=Path, required=True)
    ap.add_argument("--cycles", type=int, required=True)
    ap.add_argument("--seed", type=Path)
    ap.add_argument("--mode", choices=["cli", "census"], required=True)
    ap.add_argument("--bin-dir", type=Path, default=Path("target/release"))
    ap.add_argument("--census-bin", type=Path, default=Path("target/release/examples/sumcheck_census"))
    ap.add_argument("--vs-prove", action="store_true")
    ap.add_argument("--calibrate", action="store_true")
    ap.add_argument("--count-trace-allocations", action="store_true")
    ap.add_argument("--cross-elf", type=Path, default=Path("guests/committed/hot-cell-increment.elf"))
    args = ap.parse_args()
    root = Path.cwd()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    seed = args.seed.read_bytes() if args.seed else os.urandom(32)
    if len(seed) != 32:
        raise ValueError("seed must be exactly 32 bytes")
    (out / "seed.bin").write_bytes(seed)
    tracked = subprocess.check_output(["git", "ls-files", "-z", "crates", "Cargo.toml", "Cargo.lock", ".cargo"], text=True).split("\0")
    manifest = {p: sha(p) for p in tracked if p and Path(p).is_file()}
    (out / "source-files.json").write_text(json.dumps(manifest, sort_keys=True, indent=2)+"\n")
    cpuinfo = Path("/proc/cpuinfo").read_text()
    hardware = {
        "uname": list(os.uname()),
        "cpu_model": next(s.split(":", 1)[1].strip() for s in cpuinfo.splitlines() if s.startswith("model name")),
        "cpuinfo_sha256": hashlib.sha256(cpuinfo.encode()).hexdigest(),
        "boot_id_sha256": sha("/proc/sys/kernel/random/boot_id"),
        "affinity": sorted(os.sched_getaffinity(0)),
        "cgroup": {p: Path("/sys/fs/cgroup", p).read_text().strip() for p in ["cpu.max", "memory.max", "cpuset.cpus.effective"]},
    }
    receipt = {
        "kind": "independent_measurement", "mode": args.mode,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "source_head": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
        "source_tree": subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], text=True).strip(),
        "git_status": subprocess.check_output(["git", "status", "--short"], text=True).strip(),
        "source_files_sha256": sha(out / "source-files.json"),
        "runner_sha256": sha(__file__),
        "elf": {"path": str(args.elf), "sha256": sha(args.elf)},
        "seed_sha256": sha(out / "seed.bin"), "requested_cycles": args.cycles,
        "hardware": hardware,
        "hardware_receipt_sha256": hashlib.sha256(json.dumps(hardware, sort_keys=True).encode()).hexdigest(),
        "measurement_environment": {k: os.environ.get(k) for k in ["MAGNETAR_THREADS", "RAYON_NUM_THREADS", "MAGNETAR_TIMING", "MAGNETAR_VSR", "MAGNETAR_RSS", "MAGNETAR_ROUND_TIMING", "MAGNETAR_SPARSE_OUTER", "MAGNETAR_MMAP_KIB", "RUSTFLAGS", "RUSTC_WRAPPER"]},
        "resources_semantics": "Linux per-direct-child wait4 rusage, includes all threads; maxrss is whole-process high-water KiB; wall includes launch; no stage-local peak assertion",
        "actual_unobserved_energy_and_financial_cost": "UNKNOWN", "commands": [],
    }

    def save():
        (out / "receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True)+"\n")

    def run(label, argv):
        argv = list(map(str, argv))
        command = {"label": label, "argv": argv, "cwd": str(root), "binary_sha256": sha(argv[0])}
        receipt["commands"].append(command)
        save()
        start = time.monotonic()
        with open(out / (label+".stdout"), "wb") as stdout, open(out / (label+".stderr"), "wb") as stderr:
            proc = subprocess.Popen(argv, stdout=stdout, stderr=stderr)
            _, status, ru = os.wait4(proc.pid, 0)
            proc.returncode = os.waitstatus_to_exitcode(status)
        command.update(exit=proc.returncode, wall_s=time.monotonic()-start,
                       user_s=ru.ru_utime, sys_s=ru.ru_stime, maxrss_kib=ru.ru_maxrss,
                       major_faults=ru.ru_majflt, minor_faults=ru.ru_minflt,
                       voluntary_context_switches=ru.ru_nvcsw, involuntary_context_switches=ru.ru_nivcsw,
                       stdout_sha256=sha(out/(label+".stdout")), stderr_sha256=sha(out/(label+".stderr")))
        save()
        print(json.dumps(command), flush=True)
        return proc.returncode

    if args.mode == "census":
        command = [args.census_bin.resolve(), args.elf, out/"seed.bin", args.cycles]
        if args.vs_prove:
            command.append("--prove")
        if args.calibrate:
            command.append("--calibrate")
        if args.count_trace_allocations:
            command.append("--count-trace-allocations")
        rc = run("census", command)
        receipt["verdict"] = "CENSUS_COMPLETE" if rc == 0 else "FAILED"
        save()
        return rc

    exe = lambda name: args.bin_dir.resolve()/name
    vk, proof, public = [out / name for name in ["vk.bin", "proof.bin", "public.json"]]
    if run("preprocess", [exe("magnetar-preprocess"), "--program", args.elf, "--vk", vk]):
        return 1
    if run("prove", [exe("magnetar-prove"), "--program", args.elf, "--input", out/"seed.bin", "--cycles", args.cycles, "--proof", proof, "--public", public]):
        return 1
    vf = [exe("magnetar-verify"), "--vk", vk, "--cycles", args.cycles, "--proof", proof, "--public", public]
    if run("honest", vf):
        return 1
    blob = bytearray(proof.read_bytes())
    blob[len(blob)//2] ^= 1
    badproof = out/"proof.bad.bin"
    badproof.write_bytes(blob)
    badvf = vf.copy()
    badvf[badvf.index("--proof")+1] = badproof
    rejected = run("byte_flip", badvf) != 0
    pj = json.loads(public.read_text())
    output = bytearray.fromhex(pj["output"])
    if not output:
        raise ValueError("wrong-output probe requires a nonempty output")
    output[0] ^= 1
    pj["output"] = output.hex()
    badpublic = out/"public.bad.json"
    badpublic.write_text(json.dumps(pj)+"\n")
    badvf = vf.copy()
    badvf[badvf.index("--public")+1] = badpublic
    rejected &= run("wrong_output", badvf) != 0
    vk2 = out/"vk.other.bin"
    if run("preprocess_other", [exe("magnetar-preprocess"), "--program", args.cross_elf, "--vk", vk2]):
        return 1
    badvf = vf.copy()
    badvf[badvf.index("--vk")+1] = vk2
    rejected &= run("cross_key", badvf) != 0
    receipt.update(verdict="HONEST_AND_REJECTIONS_PASS" if rejected else "FAILED",
                   proof_bytes=proof.stat().st_size, vk_bytes=vk.stat().st_size,
                   proof_sha256=sha(proof), vk_sha256=sha(vk), public_sha256=sha(public))
    save()
    return 0 if rejected else 1


if __name__ == "__main__":
    raise SystemExit(main())
