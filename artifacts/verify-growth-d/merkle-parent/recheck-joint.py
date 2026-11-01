#!/usr/bin/env python3
"""Rebuild a source-pinned verifier offline and replay both Merkle proof arms."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

SOURCE = "b8dc4a934c62acc9bc0d963743b202cfc35027ef"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    root = Path(__file__).resolve().parents[3]
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    source = out / "source"
    target = out / "target"
    subprocess.run(["git", "-C", str(root), "worktree", "add", "--detach", str(source), SOURCE], check=True)
    env = os.environ.copy()
    if not shutil.which("cargo", path=env.get("PATH")):
        fallback = "/nix/store/sk6q51mp2b04g21rdl00vfqcfwb7apip-rust-minimal-1.99.1/bin"
        if not (Path(fallback) / "cargo").is_file():
            raise RuntimeError("cargo is unavailable; provide a Rust toolchain in PATH")
        env["PATH"] = fallback + os.pathsep + env.get("PATH", "")
    env["RUSTC_WRAPPER"] = ""
    env["CARGO_TARGET_DIR"] = str(target)
    argv = ["cargo", "build", "--release", "--offline", "--locked", "-p", "mprove", "--bin", "magnetar-verify"]
    start = time.perf_counter()
    with (out / "build.stdout").open("wb") as stdout, (out / "build.stderr").open("wb") as stderr:
        process = subprocess.Popen(argv, cwd=source, env=env, stdout=stdout, stderr=stderr)
        _, status, usage = os.wait4(process.pid, 0)
        process.returncode = os.waitstatus_to_exitcode(status)
    receipt = dict(source=SOURCE,
                   production_crates_tree=subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD:crates"], text=True).strip(),
                   argv=argv, cwd=str(source), target_dir=str(target), rustc_wrapper="",
                   compiler=subprocess.check_output(["rustc", "--version", "--verbose"], env=env, text=True),
                   exit=process.returncode, wall_s=time.perf_counter() - start,
                   user_s=usage.ru_utime, system_s=usage.ru_stime, peak_rss_kib=usage.ru_maxrss,
                   scope="Isolated locked offline source build. Compiler recorded; no cross-build timing comparison.")
    binary = target / "release/magnetar-verify"
    if process.returncode == 0:
        receipt["verifier_sha256"] = hashlib.sha256(binary.read_bytes()).hexdigest()
    receipt_path = out / "build.json"
    receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
    assert process.returncode == 0, (out / "build.stderr").read_text()
    checker = Path(__file__).with_name("check-joint-proof.py")
    subprocess.run([sys.executable, str(checker), "--verifier", str(binary), "--build-receipt", str(receipt_path), "--out", str(out / "controls")], check=True)
    subprocess.run(["git", "-C", str(root), "worktree", "remove", str(source)], check=True)
    print("PARENT_MERKLE_JOINT_OFFLINE_REPRODUCER_PASS source=b8dc4a93 honest=4 rejection=16")


if __name__ == "__main__":
    main()
