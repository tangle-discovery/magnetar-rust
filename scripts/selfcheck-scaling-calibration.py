#!/usr/bin/env python3
"""Calibrate the development ruler's arithmetic, not cryptographic validity."""
import copy
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("scaling", Path(__file__).with_name("selfcheck-scaling.py"))
scaling = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scaling)

# Boundary cases for the commission's inclusive numeric limits. Actual honest
# proofs are measured separately by selfcheck-scaling.py; these are only data.
rows = [dict(point=k, log2_t=k, retired=3 * 2**(k-2), proof_bytes=n,
             vk_bytes=155, verify_ms=[v] * 3, accepted=True)
        for k, n, v in ((12, 100, 1), (14, 200, 2), (20, 300, 8))]
assert scaling.assess(rows) == {"proof_ratio": 2, "verify_ratio": 8}
rejected = 0


def refuse(label, bad):
    global rejected
    try:
        scaling.assess(bad)
    except (ValueError, KeyError, TypeError):
        print("REJECT " + label)
        rejected += 1
    else:
        raise AssertionError("ruler accepted " + label)


refuse("missing 2^20 case", rows[:-1])
for field, value in (("proof_bytes", float("nan")), ("proof_bytes", 0),
                     ("vk_bytes", 0), ("vk_bytes", 4097),
                     ("verify_ms", [float("nan")] * 3), ("verify_ms", [0] * 3),
                     ("verify_ms", [1]), ("accepted", False),
                     ("log2_t", 8), ("retired", 256)):
    bad = copy.deepcopy(rows)
    bad[2][field] = value
    refuse(f"{field}={value}", bad)
for label, index, field, value in (("proof growth >2x", 1, "proof_bytes", 201),
                                   ("verify growth >8x", 2, "verify_ms", [8.001] * 3)):
    bad = copy.deepcopy(rows)
    bad[index][field] = value
    refuse(label, bad)
bad = copy.deepcopy(rows)
del bad[2]["proof_bytes"]
refuse("omitted proof size", bad)
print(f"PASS scaling arithmetic calibration: boundary accepted, {rejected} degraded receipts rejected")
