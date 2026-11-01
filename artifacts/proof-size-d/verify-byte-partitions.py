#!/usr/bin/env python3
"""Independently check archived byte coverage; this is not a decoder/security proof."""
import argparse
import copy
import hashlib
import json
import subprocess
from collections import Counter
from pathlib import Path

WORKER = "096ab7a481aec03a4003a78f18db672ceb99e4b0"
CASES = ("historical-25b", "current-4096", "current-16384",
         "occupied-4096", "occupied-16384")


def integer(x):
    if type(x) is not int or x < 0:
        raise ValueError("invalid nonnegative integer")
    return x


def verify(proof, anatomy):
    size = len(proof)
    if integer(anatomy["total_bytes"]) != size:
        raise ValueError("full length mismatch")
    if hashlib.sha256(proof).hexdigest() != anatomy["proof_sha256"]:
        raise ValueError("proof digest mismatch")
    cursor = 0
    kinds = Counter()
    for leaf in anatomy["leaves"]:
        start, width = integer(leaf["offset"]), integer(leaf["bytes"])
        if start != cursor:
            raise ValueError("leaf gap or overlap")
        cursor += width
        if cursor > size:
            raise ValueError("leaf exceeds proof")
        kinds[leaf["kind"]] += width
    if cursor != size:
        raise ValueError("leaves do not cover proof")
    declared = {k: integer(v) for k, v in anatomy["codec_bytes"].items()}
    if dict(kinds) != declared or sum(kinds.values()) != size:
        raise ValueError("codec totals mismatch")
    payload = 0
    previous = 0
    names = set()
    for section in anatomy["sections"]:
        start, width = integer(section["offset"]), integer(section["bytes"])
        if section["name"] in names:
            raise ValueError("duplicate section")
        names.add(section["name"])
        if start < previous or start + width > size:
            raise ValueError("section overlap or out of bounds")
        # Each supplied section is preceded by its independent LE-u32 length.
        if start < 4 or int.from_bytes(proof[start - 4:start], "little") != width:
            raise ValueError("wire section length mismatch")
        previous = start + width
        payload += width
    if previous != size:
        raise ValueError("section list ends before proof")
    if integer(anatomy["section_payload_bytes"]) != payload:
        raise ValueError("section payload mismatch")
    if integer(anatomy["framing_bytes"]) + payload != size:
        raise ValueError("framing and sections do not sum to proof")
    return {"total_bytes": size, "leaf_count": len(anatomy["leaves"]),
            "framing_bytes": size - payload,
            "sections": anatomy["sections"],
            "codec_bytes": dict(kinds), "proof_sha256": anatomy["proof_sha256"]}


def calibrate(proof, anatomy):
    controls = {}
    for name in ("wrong_total", "dropped_leaf", "leaf_overlap", "boolean_width",
                 "wrong_digest", "wrong_section_payload", "wrong_framing"):
        bad = copy.deepcopy(anatomy)
        if name == "wrong_total": bad["total_bytes"] += 1
        elif name == "dropped_leaf": del bad["leaves"][0]
        elif name == "leaf_overlap": bad["leaves"][1]["offset"] -= 1
        elif name == "boolean_width": bad["leaves"][0]["bytes"] = True
        elif name == "wrong_digest": bad["proof_sha256"] = "0" * 64
        elif name == "wrong_section_payload": bad["section_payload_bytes"] -= 1
        elif name == "wrong_framing": bad["framing_bytes"] += 1
        # A claimed verdict is not a check input.
        bad["conservation"] = True
        try:
            verify(proof, bad)
        except (ValueError, KeyError, TypeError):
            controls[name] = "REJECTED"
        else:
            raise ValueError("calibration accepted " + name)
    return controls


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--worker-ref", default=WORKER)
    ap.add_argument("--receipt", type=Path, required=True)
    args = ap.parse_args()
    def read(path):
        return subprocess.check_output(["git", "-C", str(args.repo), "show",
                                        args.worker_ref + ":" + path])
    result = {"worker_ref": args.worker_ref, "cases": {},
              "scope": "Raw byte coverage, LE-u32 section framing, codec and length sums only; no source theorem, full decoder semantics, new performance or security claim."}
    for case in CASES:
        prefix = "artifacts/proof-size-d/bytes/" + case + "/"
        proof = read(prefix + "proof.bin")
        anatomy = json.loads(read(prefix + "anatomy.json"))
        result["cases"][case] = verify(proof, anatomy)
        result["cases"][case]["requested_cycles"] = anatomy["requested_cycles"]
        result["cases"][case]["retired_rv64i"] = anatomy["retired_rv64i"]
        result["cases"][case]["padded_micro_rows"] = anatomy["padded_micro_rows"]
        if case == "historical-25b":
            result["calibration"] = calibrate(proof, anatomy)
    args.receipt.write_text(json.dumps(result, indent=2) + "\n")
    print("BYTE_PARTITIONS_REMEASURED: 5 proofs; 7 degraded controls rejected")
    for name, row in result["cases"].items():
        print(f'{name}: {row["total_bytes"]} = {row["framing_bytes"]} framing + '
              f'{sum(s["bytes"] for s in row["sections"])} section payload')


if __name__ == "__main__":
    main()
