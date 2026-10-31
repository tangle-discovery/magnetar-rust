#!/usr/bin/env python3
"""Independently rerun the published F256 stage and record integration blockers.

This does not certify a complete C3 proof or its composed security bound.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time


TESTS = [
    "full_field_bound_driver_and_low_only_replay",
    "regs_ram_high_field_roundtrip_tamper_and_canonical_tags",
    "arbitrary_high_codec_roundtrip",
    "state_and_shift_high_field_roundtrips",
    "store_high_field_roundtrip",
    "store_sparse_matches_independent_dense_high_challenges",
]
PARTS = dict(header=16, section_length_prefixes=40, virtual_spartan=11788,
             twist_regs=96560, twist_ram=118204, twist_tape=40300,
             tape_scan=43820, twist_state=2344, router_shift=7936,
             router_store=8524, shout=17128, mosaic=566152)


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--full-build", action="store_true")
    args = ap.parse_args()
    root, out = args.repo.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update(RUSTC_WRAPPER="", MAGNETAR_THREADS="2", RAYON_NUM_THREADS="2",
               CARGO_TARGET_DIR=str(out / "target"))

    def git(*a):
        return subprocess.check_output(["git", "-C", str(root), *a])

    paths = git("ls-files", "--cached", "--others", "--exclude-standard",
                "crates", "Cargo.toml", "Cargo.lock").decode().splitlines()
    sources = {p: sha(root / p) for p in paths if (root / p).is_file()}
    patch = out / "source.patch"
    patch.write_bytes(git("diff", "--binary", "HEAD", "--", "crates", "Cargo.toml", "Cargo.lock"))
    calls = []

    def run(argv, name):
        start = time.monotonic()
        p = subprocess.run(argv, cwd=root, env=env, capture_output=True, text=True)
        so, se = out / (name + ".stdout"), out / (name + ".stderr")
        so.write_text(p.stdout)
        se.write_text(p.stderr)
        calls.append(dict(argv=argv, exit=p.returncode, elapsed_seconds=time.monotonic()-start,
                          stdout=so.name, stdout_sha256=sha(so), stderr=se.name,
                          stderr_sha256=sha(se)))
        return p

    p = run(["cargo", "test", "--manifest-path",
             "work/proof-size/protocol/stage-check/Cargo.toml", "--release", "--offline",
             "--locked", "--test", "field256_stages"], "stage")
    stage_text = p.stdout + p.stderr
    executed = [Path(s) for s in re.findall(
        r"Running [^\n]*\(([^()\n]+field256_stages-[a-f0-9]+)\)", p.stderr)]
    binary_hashes = {str(p): sha(p) for p in executed if p.is_file()}
    stage_pass = p.returncode == 0 and all(
        re.search(r"test " + re.escape(n) + r" \.\.\. ok", stage_text) for n in TESTS
    ) and "test result: ok. 6 passed; 0 failed" in stage_text and len(binary_hashes) == 1
    errors = []
    full = "NOT_RUN"
    if args.full_build:
        p = run(["cargo", "build", "--release", "--offline", "--locked",
                 "--message-format=json"], "build")
        full = "PASS" if p.returncode == 0 else "BLOCKED"
        for line in p.stdout.splitlines():
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            m = msg.get("message", {})
            if msg.get("reason") == "compiler-message" and m.get("level") == "error":
                errors.append(dict(message=m["message"], code=(m.get("code") or {}).get("code"),
                                   spans=[{k: s[k] for k in ("file_name", "line_start", "line_end",
                                          "column_start", "column_end", "label")}
                                          for s in m.get("spans", []) if s.get("is_primary")]))
    groups = {}
    for error in errors:
        for filename in set(s["file_name"] for s in error["spans"]):
            groups[filename] = groups.get(filename, 0) + 1
    assert sum(PARTS.values()) == 912812
    report = dict(
        kind="evidence", checker_sha256=sha(Path(__file__)),
        source_commit=git("rev-parse", "HEAD").decode().strip(),
        source_tree=git("rev-parse", "HEAD^{tree}").decode().strip(),
        dirty_production=bool(patch.stat().st_size), source_patch_sha256=sha(patch),
        sources=sources, commands=calls, stage_pass=stage_pass, full_build=full,
        errors=errors, errors_by_primary_file=groups, compiler_errors=len(errors),
        compiler=subprocess.check_output(["rustc", "--version"], env=env, text=True).strip(),
        hardware=subprocess.check_output(["lscpu"], text=True),
        cpu_max=Path("/sys/fs/cgroup/cpu.max").read_text().strip(),
        memory_max=Path("/sys/fs/cgroup/memory.max").read_text().strip(),
        test_binaries=binary_hashes,
        before=dict(source="9a945f651e3b2f2e1b1e78901c497ea10b9872e5", T=1048576,
                    retired=732652, total_bytes=912812, components=PARTS,
                    proof_sha256="c24f7a070f53e78263639e965fc90ebd134a44814cfe5e908392d32f4087ecb7",
                    input_sha256="2b3601444671b661f7d5ab6f315c4a31c3cf09b3478477cda9cbe4b136e11942",
                    elf_sha256="a69fac2dd6cc0b9afe9d6d70dce7931f7ccad2f6e97852b6286ba3b46ee0ce66",
                    prover_sha256="8669b20198913d45fea22d169d0791e2d80e91d9801985eb8a65cbd829295e2b",
                    verifier_sha256="4c5b362637988c8e3d21f28e7c0eccdf7916e63751d9774dac1ce3e2176dfd01",
                    preprocess_sha256="be669f79a07c6079b1d2f1f569ae3a8297cf5bb9c4a8d539c1975c8458ef2927"),
        after=dict(T="UNKNOWN", retired="UNKNOWN", total_bytes="UNKNOWN",
                   components={k:"UNKNOWN" for k in PARTS}, proof_sha256="UNKNOWN",
                   cli_binary_sha256="UNKNOWN", input_sha256="UNKNOWN", elf_sha256="UNKNOWN"),
        established_full_security_bits=0, target_security_bits=120, full_error="UNKNOWN",
        limits=["stage tests omit native tape, register and complete C3 assembly",
                "isolated harness replaces only four C3 timing/RSS log functions",
                "passing reused checks is independent execution, not an independent theorem",
                "no repaired CLI proof or after-byte measurement is claimed"])
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    verdict = "PASS" if stage_pass else "FAIL"
    print(f"PROTOCOL_STAGE_{verdict}; FULL_BUILD_{full}; FULL_ERROR_UNKNOWN")
    print(json.dumps(dict(compiler_errors=len(errors), by_file=groups), sort_keys=True))
    return 1 if not stage_pass else (2 if full == "BLOCKED" else 0)


if __name__ == "__main__":
    sys.exit(main())
