#!/usr/bin/env python3
"""Replay the pinned peer's saved endpoint controls without building or proving.

This checks the packet and unchanged source sections. It does not authenticate a
prover-selected registry, rerun the native endpoint extractor, or prove the
absence of every possible CPU/register relation.
"""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import re
import subprocess


PACKET = "237d690868e05db49eedd073dd58cfaea8fd360d"
SOURCE = "7a816239f4b8ff6c9ad4c972bbb1085772822aed"
JOINT = "6a125d0ce4a2372aa5a624a73ef3a22de7b6c8bb"
BASE = "artifacts/proof-size-d/tape-consumer/endpoint-audit/"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check(repo, current):
    def blob(ref, path):
        return subprocess.check_output(
            ["git", "-C", str(repo), "show", ref + ":" + path]
        )

    def read_json(name):
        return json.loads(blob(PACKET, BASE + name))

    actual = subprocess.check_output(
        ["git", "-C", str(repo), "rev-parse", current + "^{commit}"], text=True
    ).strip()
    require(actual == current, "current source must be a full immutable commit SHA")
    receipt = read_json("receipt.json")
    require(receipt["source_commit"] == SOURCE, "wrong peer production source")
    hashes = {}
    for path, expected in receipt["source_files"].items():
        digest = hashlib.sha256(blob(SOURCE, path)).hexdigest()
        require(digest == expected, "peer source hash mismatch: " + path)
        hashes[path] = digest
    saved = ["native.rs", "source-registry.rs", "run.py", "audit.py",
             "endpoint-small.elf", "public.json"]
    for name in saved:
        data = blob(PACKET, BASE + name)
        expected = receipt["artifacts"][name]
        require(len(data) == expected["bytes"], "artifact size mismatch: " + name)
        require(hashlib.sha256(data).hexdigest() == expected["sha256"],
                "artifact hash mismatch: " + name)

    registry = read_json("registry.json")
    controls = read_json("controls.json")
    counts = dict(collections.Counter(row["type"] for row in registry))
    # Execute only the pinned, hash-checked peer adapter, never a supplied file.
    scope = {"__name__": "pinned_endpoint_adapter"}
    exec(compile(blob(PACKET, BASE + "audit.py"), PACKET + ":audit.py", "exec"), scope)
    replay = scope["run_controls"](registry)
    require(replay == controls, "saved endpoint controls do not replay exactly")
    require(replay["current_honest_endpoints"] == 130, "wrong endpoint count")
    require(replay["design_honest_factors"] == 22, "wrong DESIGN factor count")
    require(replay["rejected"] == 884, "wrong diagnostic rejection count")
    require(replay["established_bits"] == 0, "unexpected security promotion")
    dependency = [r for r in registry if r["type"] == "dependency-gap"]
    require(len(dependency) == 1, "missing/ambiguous dependency observation")
    dependency = dependency[0]
    require(dependency["name"] == "EC_A1-to-register11", "wrong dependency")
    require(dependency["s1_column_references"] == [1] * 4 + [0] * 60,
            "unexpected saved s1 column support")
    require(dependency["s2_column_references"] == [0] * 64,
            "unexpected saved s2 column support")

    # Transfer only observations whose matrix/trace source is byte-identical.
    unchanged = {}
    for path in ["crates/marith/src/s1.rs", "crates/marith/src/s2.rs",
                 "crates/marith/src/trace.rs"]:
        data = blob(current, path)
        require(data == blob(SOURCE, path), "source changed; dependency needs reaudit: " + path)
        unchanged[path] = hashlib.sha256(data).hexdigest()
    c3 = blob(current, "crates/mprove/src/c3.rs").decode()
    port_blocks = re.findall(r"let regs_codes = vec!\[(.*?)\];", c3, re.S)
    require(len(port_blocks) == 2, "expected one prover and one verifier register-port block")
    ports = []
    for block in port_blocks:
        names = re.findall(r"marith::layout::SegId::(\w+)\.code\(\)", block)
        rest = re.sub(r"marith::layout::SegId::\w+\.code\(\)\s*,?", "", block)
        require(not rest.strip(), "unparsed register-port expression")
        require(names == ["Rs1v", "Rs2v", "Rdv"], "register ports changed; reaudit required")
        ports.append(names)
    graph = read_json("graph.json")
    require(graph["source"] == SOURCE, "wrong endpoint graph source")
    require(graph["full_system_established_bits"] == 0, "graph promotes security")
    return {
        "result": "TAPE_ENDPOINT_SAVED_PACKET_PASS",
        "packet_commit": PACKET,
        "peer_source": SOURCE,
        "joint_source": current,
        "peer_source_files_checked": len(hashes),
        "saved_artifacts_hash_checked": saved,
        "registry_sha256": hashlib.sha256(blob(PACKET, BASE + "registry.json")).hexdigest(),
        "controls_sha256": hashlib.sha256(blob(PACKET, BASE + "controls.json")).hexdigest(),
        "registry_types": counts,
        "replayed_controls": {k: v for k, v in replay.items() if k != "outcomes"},
        "unchanged_matrix_and_trace_files": unchanged,
        "joint_register_port_blocks": ports,
        "saved_compiled_matrix_observation": dependency,
        "required_owner_changes": graph["required_owner_changes"],
        "scope": "saved packet replay plus byte-identical matrix/trace source and inspected register ports",
        "fresh_native_extractor_or_proof_run": False,
        "production_virtual_publicio_consumer": "DESIGN; authentication remains open",
        "full_system_established_bits": 0,
        "target_bits": 120,
        "dispute": "c309bb08b9af OPEN",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--current", default=JOINT)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = check(args.repo, args.current)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n")
    print(result["result"], "endpoints=130 design_factors=22 rejected=884 established_bits=0")


if __name__ == "__main__":
    main()
