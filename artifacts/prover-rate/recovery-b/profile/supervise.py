#!/usr/bin/env python3
"""Own one current native run; retain immutable checkpoints while it continues.

The measurement engine is the recovered native-j.py. This supervisor never
alters protocol source, duplicates an existing run, or reads another process.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

OUT = Path(__file__).resolve().parent
REPO = OUT.parents[3]
SOURCE = REPO.parent / "frozen-78ae09d"
BASE = "78ae09dd3286bb623dd6389ac119350f58335773"


def digest(path):
    p = Path(path)
    data = p.read_bytes()
    return dict(path=str(p), bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def put(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n")


def git(*args):
    return subprocess.check_output(["git", "-C", str(SOURCE), *args], text=True).strip()


def checkpoint(index, child):
    dest = OUT / "checkpoints" / f"{index:04d}"
    dest.mkdir(parents=True, exist_ok=False)
    files = []
    run = OUT / "e20"
    # Capture completed JSONL records, preserving live files separately.
    for p in sorted(run.rglob("*")) if run.exists() else []:
        if not p.is_file() or p.name.endswith(".bin"):
            continue
        data = p.read_bytes()
        truncated = False
        if p.suffix == ".jsonl" and data and not data.endswith(b"\n"):
            data = data[:data.rfind(b"\n") + 1]
            truncated = True
        target = dest / p.relative_to(run)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        files.append(dict(relative=str(p.relative_to(run)), bytes=len(data),
                          sha256=hashlib.sha256(data).hexdigest(),
                          removed_inflight_jsonl_tail=truncated))
    put(dest / "checkpoint.json", dict(
        utc=time.strftime("%FT%TZ", time.gmtime()), controller_pid=child.pid,
        controller_exit=child.returncode, final_receipt_present=(run / "native/final.json").exists(),
        status="2^20 wall=UNKNOWN; stage CPU/RSS=UNKNOWN; reason=run pending"
        if not (run / "native/final.json").exists() else "native final receipt available; assess it",
        files=files, sampling="non-atomic sequential snapshot; source native receipts authoritative"))
    # Publish only this immutable checkpoint; configured disco refspec only.
    commands = [["git", "-C", str(REPO), "add", str(dest)],
                ["git", "-C", str(REPO), "commit", "-m", f"Preserve current-release e20 checkpoint {index}"],
                ["git", "-C", str(REPO), "push"]]
    with (dest / "publication.log").open("w") as log:
        for argv in commands:
            log.write(json.dumps(argv) + "\n")
            log.flush()
            result = subprocess.run(argv, stdout=log, stderr=subprocess.STDOUT)
            log.write(f"exit={result.returncode}\n")
            log.flush()
            if result.returncode:
                break


def main():
    if (OUT / "e20").exists() or (OUT / "supervisor-launch.json").exists():
        raise RuntimeError("existing run/launch; refuse any duplicate proof")
    if git("rev-parse", "HEAD") != BASE or git("diff", BASE, "--", "Cargo.toml", "Cargo.lock", ".cargo", "crates", "vendor", "guests"):
        raise RuntimeError("frozen source changed")
    frozen = json.loads((OUT / "frozen.json").read_text())
    for item in frozen["binaries"]:
        if digest(item["path"]) != item:
            raise RuntimeError("frozen binary changed")
    put(OUT / "pre-e20-freeze.json", dict(
        source=BASE, source_tree=git("rev-parse", "HEAD^{tree}"),
        crates_tree=git("rev-parse", "HEAD:crates"), source_status=git("status", "--porcelain"),
        compiler_and_hardware=json.loads((OUT / "hardware-build-freeze.json").read_text()),
        binaries=frozen["binaries"], seed=digest(OUT / "input.bin"),
        elf=digest(SOURCE / "guests/scale/bin/fibonacci-scale.e20.elf"),
        freeze=digest(OUT / "frozen.json"), source_manifest=digest(OUT / "source-sha256.json"),
        scripts=[digest(OUT / n) for n in ["driver.py", "native-j.py", "account.py", "calibrate.py", "supervise.py"]],
        utc=time.strftime("%FT%TZ", time.gmtime()),
        proof_count_scope="one true e20 workload; selfcheck previously used a short padded e20 budget"))
    argv = [sys.executable, str(OUT / "driver.py"), "e20"]
    with (OUT / "e20-controller.stdout.log").open("wb") as so, (OUT / "e20-controller.stderr.log").open("wb") as se:
        child = subprocess.Popen(argv, cwd=SOURCE, stdout=so, stderr=se)
        put(OUT / "supervisor-launch.json", dict(argv=argv, cwd=str(SOURCE),
            supervisor_pid=os.getpid(), controller_pid=child.pid,
            utc=time.strftime("%FT%TZ", time.gmtime()), no_timeout=True, source=BASE))
        # Wait for own sampler metadata, then preserve the first checkpoint.
        while not (OUT / "e20/native/meta.json").exists():
            try:
                child.wait(timeout=0.2)
                break
            except subprocess.TimeoutExpired:
                pass
        index = 0
        checkpoint(index, child)
        while child.returncode is None:
            try:
                child.wait(timeout=60)
            except subprocess.TimeoutExpired:
                pass
            index += 1
            checkpoint(index, child)
        put(OUT / "supervisor-final.json", dict(controller_exit=child.returncode,
            final_checkpoint=index, utc=time.strftime("%FT%TZ", time.gmtime())))
        return child.returncode


if __name__ == "__main__":
    raise SystemExit(main())
