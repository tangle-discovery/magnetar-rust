#!/usr/bin/env python3
"""Rebuild and measure the two strict-budget guests without changing the budget.

Hash checks cover the pinned XKCP zero-state Keccak vector and fresh/boundary
Merkle seeds through Python hashlib. This does not establish independent ISA
execution, proof soundness, or an instruction lower bound.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def merkle(seed):
    # Five invocations, seven compression blocks including SHA-256 padding.
    h = hashlib.sha256(seed).digest()
    calls = [len(seed)]
    for level in range(2):
        sibling_input = seed + bytes([level])
        sibling = hashlib.sha256(sibling_input).digest()
        pair = sibling + h if (seed[0] >> level) & 1 else h + sibling
        h = hashlib.sha256(pair).digest()
        calls.extend([len(sibling_input), len(pair)])
    blocks = [(n + 9 + 63) // 64 for n in calls]
    assert calls == [32, 33, 64, 33, 64] and sum(blocks) == 7
    return h.hex(), {"message_bytes": calls, "compression_blocks": blocks,
                     "total_blocks": sum(blocks)}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--out", type=Path)
    ap.add_argument("--require-fit", action="store_true")
    ap.add_argument("--guests", nargs="+", choices=["keccak-f1600", "sha256-merkle-path"],
                    default=["keccak-f1600", "sha256-merkle-path"])
    args = ap.parse_args()
    root = args.repo.resolve()
    commands = []

    def run(argv, must_succeed=True):
        proc = subprocess.run([str(x) for x in argv], cwd=root,
                              text=True, capture_output=True, timeout=120)
        commands.append({"argv": [str(x) for x in argv], "exit": proc.returncode,
                         "stdout": proc.stdout.strip(), "stderr": proc.stderr.strip()})
        if must_succeed and proc.returncode:
            raise RuntimeError(json.dumps(commands[-1]))
        return proc

    vectors_file = root / "docs/sources/reference-vectors/fips.json"
    vectors = json.loads(vectors_file.read_text())
    keccak = vectors["keccak_f1600_zero"]
    source = run(["git", "rev-parse", "HEAD"]).stdout.strip()
    cpu = next((x.split(":", 1)[1].strip() for x in Path("/proc/cpuinfo").read_text()
                .splitlines() if x.startswith("model name")), "unknown")
    report = {"source_commit": source,
              "source_status": run(["git", "status", "--short"]).stdout.strip(),
              "host": {"hostname": platform.node(), "cpu_model": cpu,
                       "logical_cpus": os.cpu_count(),
                       "cpu_max": Path("/sys/fs/cgroup/cpu.max").read_text().strip(),
                       "memory_max": Path("/sys/fs/cgroup/memory.max").read_text().strip()},
              "rustc": run(["rustc", "-vV"]).stdout.strip(),
              "probe_sha256": sha(__file__), "vectors_sha256": sha(vectors_file),
              "runner_sha256": sha(root / "target/release/rvrun"),
              "normalizer_sha256": sha(root / "target/release/normalize"),
              "source_files": {"guests/link.ld": sha(root / "guests/link.ld"),
                               "guests/build.sh": sha(root / "guests/build.sh")},
              "guests": [], "commands": commands,
              "scope": "source rebuild identity, hash outputs and retired counts only; "
                       "no proof, independent ISA or universal lower-bound conclusion"}
    seeds = [bytes(32), bytes(range(32)), bytes([255]) * 32]
    seeds += [bytes([i]) + bytes(31) for i in range(1, 4)]
    seeds += [hashlib.sha256(b"verify-growth-e-source-probe" + bytes([i])).digest()
              for i in range(4)]
    with tempfile.TemporaryDirectory(prefix="strict-guests-") as directory:
        staging = Path(directory)
        for name in args.guests:
            main_rs = root / "guests/src" / name / "main.rs"
            raw, rebuilt = staging / (name + ".raw.elf"), staging / (name + ".elf")
            report["source_files"][str(main_rs.relative_to(root))] = sha(main_rs)
            for module in sorted(main_rs.parent.rglob("*.rs")):
                report["source_files"][str(module.relative_to(root))] = sha(module)
            linker = root / "guests/link.ld"
            local_linker = main_rs.parent / "link.ld"
            if name == "keccak-f1600" and local_linker.is_file():
                linker = local_linker
                report["source_files"][str(linker.relative_to(root))] = sha(linker)
            if name == "sha256-merkle-path":
                common = root / "guests/src/common/mod.rs"
                report["source_files"][str(common.relative_to(root))] = sha(common)
            run(["rustc", "--edition", "2021", "-C", "opt-level=3", "-C",
                 "target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,+zbb,-zbb",
                 "-C", "panic=abort", "-C", "code-model=small", "--target",
                 "riscv64imac-unknown-none-elf", "-C", "link-arg=-T" + str(linker),
                 "-C", "link-arg=--build-id=none", main_rs.relative_to(root), "-o", raw])
            run([root / "target/release/normalize", raw, rebuilt])
            shipped = root / "guests" / (name + ".elf")
            identity = {"guest": name, "shipped_sha256": sha(shipped),
                        "rebuilt_sha256": sha(rebuilt), "rows": []}
            identity["source_identity"] = identity["shipped_sha256"] == identity["rebuilt_sha256"]
            report["guests"].append(identity)
            for seed in seeds if name == "sha256-merkle-path" else [bytes(32)]:
                expected, ledger = (merkle(seed) if name == "sha256-merkle-path"
                                    else (keccak["output_hex"], None))
                for label, elf in [("shipped", shipped), ("rebuilt", rebuilt)]:
                    command = [root / "target/release/rvrun", elf, seed.hex(), "--cycles"]
                    diagnostic = run(command + ["1048576"])
                    count = re.fullmatch(r"cycles: ([0-9]+)", diagnostic.stderr.strip())
                    if not count or diagnostic.stdout.strip() != expected:
                        raise RuntimeError("output/count mismatch: " + name)
                    retired = int(count.group(1))
                    strict = run(command + ["4096"], must_succeed=False)
                    fits = retired <= 4096
                    if ((strict.returncode == 0) != fits or
                            (fits and strict.stdout.strip() != expected) or
                            (not fits and "did not halt within 4096" not in strict.stderr)):
                        raise RuntimeError("strict-budget control mismatch: " + name)
                    identity["rows"].append({"artifact": label, "seed_hex": seed.hex(),
                                             "input_sha256": hashlib.sha256(seed).hexdigest(),
                                             "expected": expected, "observed": diagnostic.stdout.strip(),
                                             "retired": retired, "requested": 4096,
                                             "fits": fits, "sha256_ledger": ledger})
    rows = [row for guest in report["guests"] for row in guest["rows"]]
    report["all_fit"] = all(row["fits"] for row in rows)
    report["all_rebuilds_match"] = all(g["source_identity"] for g in report["guests"])
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n")
    block_note = " merkle_compression_blocks=7" if "sha256-merkle-path" in args.guests else ""
    print(f"STRICT_GUEST_DIAGNOSTIC outputs={len(rows)}/{len(rows)} "
          f"rebuilds={sum(g['source_identity'] for g in report['guests'])}/{len(report['guests'])} "
          f"fit={sum(row['fits'] for row in rows)}/{len(rows)}{block_note}")
    return int(not report["all_rebuilds_match"] or (args.require_fit and not report["all_fit"]))


if __name__ == "__main__":
    raise SystemExit(main())
