#!/usr/bin/env python3
"""Independently recompile the saved VM and consumer host diagnostic."""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REF = "f75bddf18339884609b53a88a31cf062841f3c46"
PREFIX = "artifacts/proof-size-d/tape-consumer/"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--rustc", default="/opt/cache/cargo/bin/rustc")
    ap.add_argument("--receipt", type=Path, required=True)
    ap.add_argument("--log", type=Path, required=True)
    args = ap.parse_args()

    def read(ref, path):
        return subprocess.check_output(["git", "-C", str(args.repo), "show", ref + ":" + path])

    source_receipt = json.loads(read(REF, PREFIX + "receipt.json"))
    required = ["vm_events.rs", "replay.py", "current-kinds.rs", "current-leaves.json",
                "design-schedules.json", "guest-images.json", "knowledge_rerun.py"]
    snapshots = ["source/" + Path(p).name for p in source_receipt["source_sha256"]
                 if p.startswith("crates/mvm/src/")]
    required += snapshots
    checked = {}
    for path, digest in source_receipt["source_sha256"].items():
        snapshot = PREFIX + "source/" + Path(path).name if path.startswith("crates/") else path
        body = read(REF, snapshot)
        if hashlib.sha256(body).hexdigest() != digest:
            raise ValueError("source snapshot hash mismatch: " + path)
        if path.startswith("crates/mvm/src/"):
            for revision in (source_receipt["source_commit"], "017746a9ffdcb19e0018a2963940618de987879d"):
                if hashlib.sha256(read(revision, path)).hexdigest() != digest:
                    raise ValueError("production VM source drift: " + revision + ":" + path)
        checked[path] = digest

    compiler = subprocess.check_output([args.rustc, "-Vv"], text=True)
    sysroot = subprocess.check_output([args.rustc, "--print", "sysroot"], text=True).strip()
    compiler_binary = Path(sysroot) / "bin" / "rustc"
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="consumer-parent-", dir=Path(__file__).parent) as tmp:
        stage = Path(tmp)
        for name in required:
            body = read(REF, PREFIX + name).decode()
            target = stage / (name + ".md")
            target.parent.mkdir(parents=True, exist_ok=True)
            language = "rust" if name.endswith(".rs") else "python" if name.endswith(".py") else "json"
            target.write_text("```" + language + "\n" + body + "```")
        runner = stage / "knowledge_rerun.py"
        runner.write_bytes(read(REF, PREFIX + "knowledge_rerun.py"))
        replay_environment = dict(os.environ, CONSUMER_RUSTC=args.rustc)
        run = subprocess.run([sys.executable, str(runner)], cwd=stage, env=replay_environment,
                             capture_output=True, text=True)
    args.log.write_text(run.stdout + run.stderr)
    if run.returncode:
        raise ValueError("consumer replay failed; exact stdout/stderr retained in " + str(args.log))
    required_lines = [
        "CONSUMER DIAGNOSTIC PASS honest=16 malformed_rejected=240 vm_faults=4 events=177; production_authentication=UNPROVEN",
        "GEOMETRY REPLAY PASS current_base=56 direct=5 public=114 DESIGN_schedules=20",
        "KNOWLEDGE SOURCE REPLAY PASS; immutable fenced source and ELF images only",
    ]
    if any(line not in run.stdout.splitlines() for line in required_lines):
        raise ValueError("consumer counts/geometry markers changed")
    result = {
        "worker_ref": REF, "worker_vm_source_commit": source_receipt["source_commit"],
        "contract_materialized_source": "017746a9ffdcb19e0018a2963940618de987879d",
        "snapshot_hashes_checked": checked,
        "compiler": compiler, "compiler_binary_path": str(compiler_binary),
        "compiler_file_sha256": hashlib.sha256(compiler_binary.read_bytes()).hexdigest(),
        "compiler_launcher_sha256": hashlib.sha256(Path(args.rustc).read_bytes()).hexdigest(),
        "seed_hex": source_receipt["seed_hex"],
        "source_pages_materialized": len(required), "exit": run.returncode,
        "stdout": run.stdout, "stderr": run.stderr,
        "log_sha256": hashlib.sha256(args.log.read_bytes()).hexdigest(),
        "elapsed_diagnostic_seconds": time.monotonic() - started,
        "counts": {"honest_streams": 16, "malformed_rejected": 240, "invalid_elf_faults": 4,
                   "events": 177, "current_Base_occurrences": 56, "direct_claims": 5,
                   "public_finals": 114, "DESIGN_degree_fixtures": 20},
        "scope": "Actual VM and host-relation diagnostic recompiled from immutable Git-backed fenced snapshots; factor geometry rechecked. No proof, speed or proof-size improvement measured. Parent did not download or claim fresh digests for worker Knowledge pages.",
        "production_authentication": "UNPROVEN", "reduction_status": "DESIGN",
        "established_bits": 0, "target_bits": 120, "dispute": "c309bb08b9af remains open",
    }
    args.receipt.write_text(json.dumps(result, indent=2) + "\n")
    print("PARENT_CONSUMER_REPLAY_PASS: honest16/malformed240/ELFfaults4; Base56/direct5/public114; DESIGNdegrees20; production_authentication=UNPROVEN")


if __name__ == "__main__":
    main()
