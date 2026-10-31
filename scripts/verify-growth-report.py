#!/usr/bin/env python3
"""Calculate paired verifier growth from native receipts, never missing data.

This checks receipt completeness and arithmetic, not protocol soundness. The
receipts must retain raw native outputs for a separate rerun. All dimensions are
reported separately: a padded-row ratio cannot stand for instruction growth.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
import statistics


class Incomplete(ValueError):
    pass


def positive(value, label):
    if isinstance(value, bool) or not isinstance(value, (float, int)):
        raise Incomplete(f"{label}: missing numeric value")
    if not math.isfinite(value) or value <= 0:
        raise Incomplete(f"{label}: must be finite and positive")
    return value


def integer(value, label):
    positive(value, label)
    if not isinstance(value, int):
        raise Incomplete(f"{label}: must be an integer")
    return value


def required(mapping, key):
    value = mapping.get(key)
    if value is None or value == "" or value == [] or value == {}:
        raise Incomplete(f"missing {key}")
    return value


def read_case(path):
    data = json.loads(path.read_text())
    if not isinstance(data, dict):
        raise Incomplete("receipt must be an object")
    for key in ("source_commit", "binary_sha256", "proof_sha256", "vk_sha256",
                "input_hex", "hardware", "host_configuration", "workload",
                "argv", "environment", "raw_receipt"):
        required(data, key)
    for key, length in (("source_commit", 40), ("binary_sha256", 64),
                        ("proof_sha256", 64), ("vk_sha256", 64), ("input_hex", 64)):
        value = data[key]
        if not isinstance(value, str) or len(value) != length or any(
                c not in "0123456789abcdef" for c in value):
            raise Incomplete(f"{key}: noncanonical identity")
    for key in ("requested_cycles", "retired_instructions", "virtual_rows", "padded_rows"):
        integer(data.get(key), key)
    if data["retired_instructions"] > data["requested_cycles"]:
        raise Incomplete("execution exceeded requested budget")
    if data["virtual_rows"] > data["padded_rows"]:
        raise Incomplete("virtual rows exceed padded proof rows")
    samples = required(data, "samples")
    if not isinstance(samples, list) or len(samples) < 3:
        raise Incomplete("need at least three completed native verifier samples")
    for sample in samples:
        if not isinstance(sample, dict):
            raise Incomplete("native sample must be an object")
        if sample.get("exit") != 0 or isinstance(sample.get("exit"), bool):
            raise Incomplete("honest native verifier did not exit zero")
        for key in ("wall_ms", "cpu_ms", "maxrss_kib"):
            positive(sample.get(key), key)
        required(sample, "raw_output")
    controls = required(data, "controls")
    if not isinstance(controls, dict):
        raise Incomplete("native controls must be an object")
    for name in ("modified_proof", "wrong_output", "cross_program"):
        control = required(controls, name)
        if not isinstance(control, dict):
            raise Incomplete(f"{name}: control must be an object")
        code = control.get("exit")
        if isinstance(code, bool) or not isinstance(code, int) or code <= 0:
            raise Incomplete(f"{name}: native rejection not established")
        required(control, "argv")
        required(control, "raw_output")
    return data


def assess(small, large):
    for key in ("source_commit", "binary_sha256", "hardware", "host_configuration",
                "workload", "environment"):
        if small[key] != large[key]:
            raise Incomplete(f"unpaired {key}")
    walls = [statistics.median(x["wall_ms"] for x in c["samples"])
             for c in (small, large)]
    growth = walls[1] / walls[0]
    ratios = {key: large[key] / small[key] for key in
              ("requested_cycles", "retired_instructions", "virtual_rows", "padded_rows")}
    # Every ratio has its own meaning. Budget/geometry never proves true work.
    exact = ratios["retired_instructions"] == 256
    target_budgets = (small["requested_cycles"], large["requested_cycles"]) == (4096, 1048576)
    return {"scope": "native receipt arithmetic; full soundness remains separately gated",
            "verifier_wall_median_ms": walls, "verifier_growth": growth,
            "dimension_ratios": ratios, "growth_at_most_8": growth <= 8,
            "exact_retired_256x": exact,
            "commission_budget_pair": target_budgets,
            "exact_retirement_diagnostic": "exactly 256x" if exact else "see measured dimension ratio",
            "acceptance": "UNKNOWN: operator check and protocol premises remain separate"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("small", type=Path)
    parser.add_argument("large", type=Path)
    args = parser.parse_args()
    try:
        result = assess(read_case(args.small), read_case(args.large))
    except (Incomplete, KeyError, TypeError, ValueError, OSError) as error:
        print(json.dumps({"status": "UNKNOWN", "reason": str(error)}, allow_nan=False))
        return 2
    result["receipt_sha256"] = [hashlib.sha256(p.read_bytes()).hexdigest()
                                for p in (args.small, args.large)]
    print(json.dumps(result, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
