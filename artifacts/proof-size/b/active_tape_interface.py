#!/usr/bin/env python3
"""Extract the active baseline tape interface; no security certificate."""
import hashlib
import json
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[3]
baseline = "f1b9fcf"
queries = {
    "crates/mprove/src/c3.rs": [
        "build_ohf_support, build_tape_tables, prove_tape, rom_bit_table",
        "let (tape_proof, tape_claims) = prove_tape(",
        "let tape_proof = tape_stage_from_bytes(",
        "let tape_claims = verify_tape(",
    ],
    "crates/mprove/src/memstages.rs": [
        "pub(crate) fn embed_point(pt: &[K]) -> Vec<F256>",
        "pub struct ScProof", "pub struct TapeStageProof",
        "pub fn fresh_point(", "pub fn prove_tape(",
        "pub fn verify_tape(", "pub fn tape_stage_to_bytes(",
        "pub fn tape_stage_from_bytes(",
    ],
}
out = {"kind": "source-interface-diagnostic", "baseline": baseline,
       "certificate": False, "files": {}}
for rel, needles in queries.items():
    raw = (root / rel).read_bytes()
    frozen = subprocess.check_output(["git", "-C", str(root), "show", f"{baseline}:{rel}"])
    lines = raw.decode().splitlines()
    found = []
    for needle in needles:
        matches = [i for i, line in enumerate(lines) if needle in line]
        if len(matches) != 1:
            raise SystemExit(f"ambiguous or missing source marker: {rel}: {needle}")
        i = matches[0]
        found.append({"line": i + 1, "source": lines[i:i + 8]})
    out["files"][rel] = {"sha256": hashlib.sha256(raw).hexdigest(),
        "matches_frozen_baseline": raw == frozen, "entrypoints": found}
print(json.dumps(out, indent=2))
