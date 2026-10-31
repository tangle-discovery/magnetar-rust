#!/usr/bin/env python3
"""Retime existing TRUE trace proofs with frozen binaries; never re-prove or pad.

Cold full-CLI <=8x is reported separately from legacy22a warm diagnostics.
Required open gates make all timings unsafe diagnostic baselines.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import statistics
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--growth", type=Path, required=True)
    ap.add_argument("--bins", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    spec = importlib.util.spec_from_file_location("hostile", ROOT / "scripts/hostile-verifier.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    source = args.growth.resolve()
    original = json.loads((source / "receipt.json").read_text())
    p = m.Probe(args.out, args.bins)
    for name in ["preprocess", "prove", "verify"]:
        assert p.receipt["binaries"][name]["sha256"] == original["binaries"][name]["sha256"]
    inputs = []
    for k in [12,20]:
        dest = source / f"true-e{k}"
        fixture = original["fixtures"][f"true-e{k}"]
        for name, digest in fixture["hashes"].items(): assert m.sha(dest / name) == digest
        log_t, retired = struct.unpack_from("<II", (dest / "proof.bin").read_bytes(), 8)
        assert log_t == k and 2**(k-1) < retired <= 2**k
        inputs.append((dest / "input.bin").read_bytes())
    assert inputs[0] == inputs[1]
    p.receipt["original_receipt_sha256"] = m.sha(source / "receipt.json")
    p.receipt["fixtures"] = original["fixtures"]
    p.receipt["native_source"] = original["source_base"]
    p.receipt["method"] = "five interleaved cold CLI runs per side; warm repeats are separate diagnostics"
    p.save()
    def verify(k, label):
        dest = source / f"true-e{k}"
        return p.run(label, [p.bins / "magnetar-verify", "--vk", dest / "vk.bin",
                     "--cycles", 1 << k, "--proof", dest / "proof.bin", "--public",
                     dest / "public.json"], 0)
    for i in range(5):
        for k in ([12,20] if i%2 == 0 else [20,12]): verify(k, f"cold-e{k}-{i}")
    med = {k: statistics.median(r["wall_s"] for r in p.rows
                              if r["name"].startswith(f"cold-e{k}-")) for k in [12,20]}
    p.receipt["cold_cli"] = {"median_wall_s": med, "ratio": med[20]/med[12],
                              "bar": 8, "pass": med[20] <= 8*med[12]}
    warm = {}
    p.env["MAGNETAR_VERIFY_REPEAT"] = "7"
    for k in [12,20]:
        verify(k, f"warm-e{k}")
        log = (p.out / f"warm-e{k}.log").read_text()
        values = [float(v) for v in re.findall(r"\[verify-warm\] run \d+/7 ([0-9.]+) ms ACCEPT", log)]
        assert len(values) == 7
        warm[k] = {"wall_ms": values, "median_excluding_first_ms": statistics.median(values[1:])}
    p.receipt["legacy22a_warm_diagnostic"] = {"points": warm,
        "ratio": warm[20]["median_excluding_first_ms"] / warm[12]["median_excluding_first_ms"],
        "scope": "diagnostic only; not a substitute verdict for full CLI, fixed outside check or whole security"}
    p.save()
    print("TRUE_GROWTH_COLD", json.dumps(p.receipt["cold_cli"]))
    print("TRUE_GROWTH_WARM_DIAGNOSTIC", p.receipt["legacy22a_warm_diagnostic"]["ratio"])
    sys.exit(0 if p.receipt["cold_cli"]["pass"] else 1)


if __name__ == "__main__":
    main()
