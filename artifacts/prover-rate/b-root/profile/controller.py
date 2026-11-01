#!/usr/bin/env python3
"""Frozen native baseline/calibration and durable true-trace experiment driver.

No timeouts or repeated status checks. Each child runs to completion. Receipts
are data; account.py recomputes accounting and verifier returncodes decide the
limited native acceptance controls. No security certificate is inferred.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[4]
OUT = Path(__file__).resolve().parent
BASE = "52c15195e372abcd736577d2a987f2ce7631dbd6"
ENV = dict(os.environ)
ENV["PATH"] = "/opt/cache/cargo/bin:" + ENV["PATH"]
ENV.pop("RUSTC_WRAPPER", None)
ENV.update(CARGO_HOME="/opt/cache/cargo", RUSTUP_HOME="/home/agent/.rustup", RUSTUP_TOOLCHAIN="1.90.0")
ENV.update(MAGNETAR_THREADS="8", RAYON_NUM_THREADS="8", MAGNETAR_TIMING="1", MAGNETAR_RSS="1")


def digest(path):
    p = Path(path).resolve()
    return {"path": str(p), "bytes": p.stat().st_size,
            "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}


def put(path, value):
    Path(path).write_text(json.dumps(value, indent=2, allow_nan=False) + "\n")


def command(argv, label, cwd=ROOT, expected=0, env=ENV):
    dest = OUT / label
    dest.parent.mkdir(parents=True, exist_ok=True)
    start = time.monotonic()
    with Path(str(dest) + ".stdout.log").open("wb") as stdout, Path(str(dest) + ".stderr.log").open("wb") as stderr:
        result = subprocess.run([str(x) for x in argv], cwd=cwd, env=env, stdout=stdout, stderr=stderr)
    receipt = {"argv": [str(x) for x in argv], "cwd": str(cwd), "exit_code": result.returncode,
               "elapsed_s_controller": time.monotonic() - start,
               "stdout": digest(str(dest) + ".stdout.log"), "stderr": digest(str(dest) + ".stderr.log")}
    put(str(dest) + ".receipt.json", receipt)
    if expected == "nonzero":
        if result.returncode == 0:
            raise RuntimeError("native negative control accepted: " + label)
    elif result.returncode != expected:
        raise RuntimeError("native command failed: " + label + " rc=" + str(result.returncode))
    return receipt


def git(*argv):
    return subprocess.check_output(["git", *argv], cwd=ROOT, text=True).strip()


def freeze():
    tracked = ["Cargo.toml", "Cargo.lock", "magnetar.json", ".cargo", "crates", "vendor", "guests"]
    if git("diff", BASE, "--", *tracked):
        raise RuntimeError("baseline code differs from52c1519")
    bindir = OUT / "bin"
    bindir.mkdir(exist_ok=False)
    for name in ["magnetar-prove", "magnetar-preprocess", "magnetar-verify"]:
        shutil.copy2(ROOT / "target/release" / name, bindir / name)
        (bindir / name).chmod(0o555)
    shutil.copy2(ROOT / "benches/v6/run/fibonacci-scale.e20/seed.bin", OUT / "input.bin")
    shutil.copy2(ROOT / "artifacts/root-j/release-profile/trace_receipt.rs", OUT / "trace_receipt.rs")
    command(["rustc", "--edition=2021", "-O", "-C", "panic=abort", OUT / "trace_receipt.rs",
             "--extern", "mvm=target/release/libmvm.rlib", "--extern", "mprove=target/release/libmprove.rlib",
             "--extern", "mpcs=target/release/libmpcs.rlib", "-L", "dependency=target/release/deps",
             "-o", bindir / "trace-receipt"], "compile-trace")
    (bindir / "trace-receipt").chmod(0o555)
    command(["rustc", "-Vv"], "rustc-Vv")
    command(["cargo", "-V"], "cargo-V")
    command(["cc", "--version"], "cc-version")
    files = {}
    for item in git("ls-files", "-z", *tracked).split("\0"):
        if item:
            files[item] = digest(ROOT / item)
    put(OUT / "source-sha256.json", {"baseline_commit": BASE, "files": files})
    put(OUT / "frozen.json", {"baseline_source": BASE, "harness_commit_at_freeze": git("rev-parse", "HEAD"),
        "baseline_crates_tree": git("rev-parse", BASE + ":crates"), "actual_crates_tree": git("rev-parse", "HEAD:crates"),
        "build_argv": ["cargo", "build", "--release", "--offline", "--locked"],
        "build_cwd": str(ROOT), "release": {"opt_level": 3, "lto": "thin", "codegen_units": 4, "panic": "abort"},
        "build_env": {k: ENV.get(k) for k in ["CARGO_HOME", "RUSTUP_HOME", "RUSTC_WRAPPER", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_TARGET_DIR"]},
        "measurement_env": {k: ENV[k] for k in ["MAGNETAR_THREADS", "RAYON_NUM_THREADS", "MAGNETAR_TIMING", "MAGNETAR_RSS"]},
        "binaries": [digest(p) for p in sorted(bindir.iterdir())], "seed": digest(OUT / "input.bin"),
        "elf_e12": digest(ROOT / "guests/scale/bin/fibonacci-scale.e12.elf"),
        "elf_e20": digest(ROOT / "guests/scale/bin/fibonacci-scale.e20.elf"),
        "rustc_Vv": (OUT / "rustc-Vv.stdout.log").read_text(), "cargo_V": (OUT / "cargo-V.stdout.log").read_text(),
        "source_manifest": digest(OUT / "source-sha256.json"),
        "hardware": {"cpuinfo": Path("/proc/cpuinfo").read_text(), "uname": list(os.uname()), "affinity": sorted(os.sched_getaffinity(0)), "cgroup": {p: Path("/sys/fs/cgroup/" + p).read_text() for p in ["cpu.max", "cpu.stat", "memory.max", "memory.current", "memory.events", "cpuset.cpus.effective"]}},
        "source_tree": git("rev-parse", BASE + "^{tree}"),
        "instrument_hashes": [digest(p) for p in [OUT / "controller.py", ROOT / "benches/prover-profile/native-j.py", OUT / "ruler/account.py", OUT / "ruler/calibrate.py", OUT / "ruler/independent-profile-calibration.py"]],
        "scope": "exact baseline protocol tree52c1519; artifacts-only commits may change harness HEAD; established security0"})


def native_run(log_t, label):
    elf = ROOT / f"guests/scale/bin/fibonacci-scale.e{log_t}.elf"
    work = OUT / label
    resuming = work.exists()
    if resuming and not (work / "native/final.json").exists():
        raise RuntimeError("existing run has no final receipt; leave process alive; do not launch another")
    work.mkdir(exist_ok=True)
    # Source-bound independent execution/geometry probe, outside proof stopwatch.
    if not resuming:
        command([OUT / "bin/trace-receipt", elf, OUT / "input.bin", 1 << log_t], label + "/trace")
    lines = (work / "trace.stdout.log").read_text().splitlines()
    trace = json.loads(lines[0])
    if not resuming:
        put(work / "trace.json", trace)
        command([OUT / "bin/magnetar-preprocess", "--program", elf, "--vk", work / "vk.bin"], label + "/preprocess")
    native_argv = [OUT / "bin/magnetar-prove", "--program", elf, "--input", OUT / "input.bin",
                   "--cycles", 1 << log_t, "--proof", work / "proof.bin", "--public", work / "public.json"]
    runner_argv = [sys.executable, ROOT / "benches/prover-profile/native-j.py", "--out", work / "native",
                   "--identity", elf, "--identity", OUT / "input.bin", "--", *native_argv]
    if not resuming:
        put(work / "launch.json", {"native_argv": [str(x) for x in native_argv],
            "controller_argv": [str(x) for x in runner_argv], "harness_source": git("rev-parse", "HEAD"),
            "baseline_source": BASE, "start_utc": time.strftime("%FT%TZ", time.gmtime()),
            "operator_stop_only": True, "no_timeout": True})
        if log_t == 20:
            with (OUT / "e20-launch-once.json").open("x") as guard:
                json.dump({"controller_pid": os.getpid(), "utc": time.strftime("%FT%TZ",time.gmtime()), "argv": [str(x) for x in runner_argv]}, guard)
        command(runner_argv, label + "/controller")
    # External verifier working directory contains no guest. This is file-set
    # separation, not a kernel-enforced filesystem jail.
    verify_dir = work / "verifier-files-only"
    verify_dir.mkdir(exist_ok=True)
    for name in ("proof.bin", "public.json", "vk.bin"):
        shutil.copy2(work / name, verify_dir / name)
    verify_argv = [OUT / "bin/magnetar-verify", "--vk", "vk.bin", "--cycles", 1 << log_t,
                   "--proof", "proof.bin", "--public", "public.json"]
    command(verify_argv, label + ("/verify-resume" if resuming else "/verify"), cwd=verify_dir)
    public = json.loads((work / "public.json").read_bytes())
    seed = (OUT / "input.bin").read_bytes()
    iterations = {12: 623, 20: 146525}[log_t]
    x, y = int.from_bytes(seed[8:16], "little"), int.from_bytes(seed[16:24], "little")
    for _ in range(iterations):
        x, y = y, (x + y) % (1 << 64)
    expected_output = x.to_bytes(8, "little").hex()
    if public["output"] != expected_output or trace["output"] != expected_output or public["input"] != seed.hex():
        raise RuntimeError("independent Fibonacci output/seed mismatch")
    proof = (work / "proof.bin").read_bytes()
    # Canonical wire.rs: magic4/version_u32/log_t_u32/retired_u32.
    if proof[:4] != b"MAGP" or int.from_bytes(proof[4:8], "little") != 1 or int.from_bytes(proof[8:12], "little") != log_t or int.from_bytes(proof[12:16], "little") != trace["retired_rv64i"]:
        raise RuntimeError("native proof header/trace mismatch")
    if (work / "vk.bin").stat().st_size > 4096:
        raise RuntimeError("VK exceeds compact cap")
    source = json.loads((work / "native/meta.json").read_bytes())["source"]
    command([sys.executable, OUT / "ruler/account.py", work / "native", "--trace", work / "trace.json",
             "--source", source, "--target-log", log_t], label + "/account")
    put(work / "honest.json", {"native_verifier_exit": 0, "prover_self_verification": "required by source CLI before file writes",
        "independent_expected_output": expected_output, "trace": trace, "vk_bytes": (work / "vk.bin").stat().st_size,
        "files": [digest(work / name) for name in ["proof.bin", "public.json", "vk.bin", "trace.json"]],
        "scope": "native controls and diagnostic profile, not soundness certificate"})
    # Negative controls cover wire, public binding and budget equality. Selfcheck
    # separately covers its cross-program key and 16 distributed proof flips.
    bad = bytearray(proof)
    bad[len(bad) // 2] ^= 1
    (verify_dir / "bad-proof.bin").write_bytes(bad)
    bad_proof_argv = list(verify_argv)
    bad_proof_argv[6] = "bad-proof.bin"
    command(bad_proof_argv, label + "/reject-proof", cwd=verify_dir, expected="nonzero")
    altered = dict(public)
    altered["output"] = (bytes([int(public["output"][:2], 16) ^ 1]) + bytes.fromhex(public["output"])[1:]).hex()
    put(verify_dir / "bad-public.json", altered)
    command([*verify_argv[:-1], "bad-public.json"], label + "/reject-output", cwd=verify_dir, expected="nonzero")
    command([OUT / "bin/magnetar-verify", "--vk", "vk.bin", "--cycles", (1 << log_t) - 1,
             "--proof", "proof.bin", "--public", "public.json"], label + "/reject-budget", cwd=verify_dir, expected="nonzero")
    command([OUT / "bin/magnetar-preprocess", "--program", ROOT / "guests/hot-cell-increment.elf", "--vk", verify_dir / "wrong-key.bin"], label + "/wrong-key-preprocess")
    command([OUT / "bin/magnetar-verify", "--vk", "wrong-key.bin", "--cycles", 1 << log_t, "--proof", "proof.bin", "--public", "public.json"], label + "/reject-key", cwd=verify_dir, expected="nonzero")
    return work, source


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("stage", choices=["freeze", "calibrate", "e20", "selfcheck"])
    a = ap.parse_args()
    put(OUT / "controller-state.json", {"pid": os.getpid(), "session_id": os.getsid(0), "phase": a.stage, "status": "running", "utc": time.strftime("%FT%TZ",time.gmtime()), "artifact_root": str(OUT), "controller_argv": sys.argv})
    if a.stage == "freeze":
        freeze()
    elif a.stage == "calibrate":
        work, source = native_run(12, "calibration-e12")
        command([sys.executable, OUT / "ruler/calibrate.py", work / "native", "--trace", work / "trace.json",
                 "--source", source, "--target-log", 12], "calibration-canaries")
    elif a.stage == "selfcheck":
        env = dict(ENV, GUEST_ELF=str(ROOT / "guests/fibonacci.elf"), GUEST_ELF2=str(ROOT / "guests/hot-cell-increment.elf"))
        command(["bash", ROOT / "scripts/selfcheck.sh"], "selfcheck", env=env)
    else:
        for item in json.loads((OUT / "frozen.json").read_bytes())["binaries"]:
            if digest(item["path"]) != item:
                raise RuntimeError("frozen native binary changed")
        work, _ = native_run(20, "e20")
        put(OUT / "completed.json", {"status": "NATIVE_DIAGNOSTIC_COMPLETE", "receipt": str(work),
            "security_bits_established": 0, "stop": "operator controls continuation; no tuning while gates open"})
    put(OUT / (a.stage + "-done.json"), {"stage": a.stage, "status": "DONE", "pid": os.getpid(), "utc": time.strftime("%FT%TZ",time.gmtime())})
    print(json.dumps({"stage": a.stage, "status": "DONE"}), flush=True)


if __name__ == "__main__":
    main()
