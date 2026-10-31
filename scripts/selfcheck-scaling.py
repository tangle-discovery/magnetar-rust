#!/usr/bin/env python3
"""Measure actual trace growth; a larger --cycles flag alone is insufficient.

The receipt includes raw samples and artifact hashes. Failed or missing work
cannot become a passing measurement. This is a development ruler, not the
withheld acceptance check or an independent security review.
"""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import statistics
import struct
import subprocess
import sys
import time


def assess(rows):
    by_point = {row["point"]: row for row in rows}
    if len(rows) != 3 or set(by_point) != {12, 14, 20}:
        raise ValueError("all three points 12,14,20 are required")
    for k, row in by_point.items():
        for field in ("point", "log2_t", "retired", "proof_bytes", "vk_bytes"):
            if type(row[field]) is not int:
                raise ValueError(f"point {k}: {field} must be an integer")
        if row["log2_t"] != k or not (2 ** (k - 1) < row["retired"] <= 2**k):
            raise ValueError(f"point {k}: proof is outside the actual trace bucket")
        if row["proof_bytes"] <= 0 or not (0 < row["vk_bytes"] <= 4096):
            raise ValueError(f"point {k}: invalid proof/key size")
        samples = row["verify_ms"]
        if len(samples) != 3 or not all(
            type(x) in (float, int) and math.isfinite(x) and x > 0 for x in samples
        ):
            raise ValueError(f"point {k}: three finite positive verify samples required")
        if row["accepted"] is not True:
            raise ValueError(f"point {k}: honest verification did not complete")
    proof_ratio = by_point[14]["proof_bytes"] / by_point[12]["proof_bytes"]
    verify_ratio = statistics.median(by_point[20]["verify_ms"]) / statistics.median(
        by_point[12]["verify_ms"]
    )
    if proof_ratio > 2:
        raise ValueError(f"proof growth {proof_ratio:.6f} exceeds 2x")
    if verify_ratio > 8:
        raise ValueError(f"verify growth {verify_ratio:.6f} exceeds 8x")
    return {"proof_ratio": proof_ratio, "verify_ratio": verify_ratio}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def measure(root, binary, out):
    out.mkdir(parents=True, exist_ok=True)
    seed = os.urandom(32)
    (out / "seed.bin").write_bytes(seed)
    rows = []
    receipt = {
        "source": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
        "host": platform.node(),
        "platform": platform.platform(),
        "seed_hex": seed.hex(),
        "binaries": {name: sha(binary / name) for name in (
            "magnetar-preprocess", "magnetar-prove", "magnetar-verify"
        )},
        "rows": rows,
    }
    env = dict(os.environ, MAGNETAR_VERIFY_REPEAT="1")

    def run(argv, log, cwd=root):
        with log.open("wb") as f:
            start = time.perf_counter_ns()
            result = subprocess.run([str(a) for a in argv], cwd=cwd, env=env,
                                    stdout=f, stderr=subprocess.STDOUT)
            elapsed = (time.perf_counter_ns() - start) / 1e6
        if result.returncode:
            raise RuntimeError(f"{argv[0]} exited {result.returncode}; see {log}")
        return elapsed

    try:
        for k in (12, 14, 20):
            d = out / f"e{k}"
            d.mkdir(exist_ok=True)
            guest = root / "guests/scale/bin" / f"fibonacci-scale.e{k}.elf"
            if not guest.is_file():
                raise FileNotFoundError(f"missing calibrated scale guest {guest}")
            run([binary / "magnetar-preprocess", "--program", guest, "--vk", d / "vk.bin"], d / "preprocess.log")
            prove_ms = run([
                binary / "magnetar-prove", "--program", guest, "--input", out / "seed.bin",
                "--cycles", str(2**k), "--proof", d / "proof.bin", "--public", d / "public.json",
            ], d / "prove.log")
            proof = (d / "proof.bin").read_bytes()
            if len(proof) < 16 or proof[:4] != b"MAGP":
                raise ValueError(f"point {k}: invalid proof header")
            _, log2_t, retired = struct.unpack_from("<III", proof, 4)
            # Only these three files are exposed in the verifier's working directory.
            argv = [binary / "magnetar-verify", "--vk", "vk.bin", "--cycles", str(2**k),
                    "--proof", "proof.bin", "--public", "public.json"]
            run(argv, d / "verify-warmup.log", d)
            samples = [run(argv, d / f"verify-{i}.log", d) for i in range(3)]
            row = {
                "point": k, "guest_sha256": sha(guest), "log2_t": log2_t,
                "retired": retired, "proof_bytes": len(proof),
                "vk_bytes": (d / "vk.bin").stat().st_size, "prove_ms": prove_ms,
                "verify_ms": samples, "accepted": True,
                "proof_sha256": sha(d / "proof.bin"), "public_sha256": sha(d / "public.json"),
            }
            rows.append(row)
            print(json.dumps(row), flush=True)
            (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        receipt["assessment"] = assess(rows)
        receipt["complete"] = True
        print("PASS true-trace scaling " + json.dumps(receipt["assessment"]), flush=True)
    finally:
        (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--bin", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    root = args.root.resolve()
    measure(root, (args.bin or root / "target/release").resolve(), args.out.resolve())


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as error:
        print(f"FAIL/UNKNOWN true-trace scaling: {error}", file=sys.stderr)
        sys.exit(1)
