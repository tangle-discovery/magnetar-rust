#!/usr/bin/env python3
"""Source-bound field-call inventory; evidence, not a soundness theorem.

The full call graph and every arithmetic/codec consumer still require review.
This enumerates both live code and reference/test paths without conflating them.
"""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, default=Path.cwd())
    args = p.parse_args()
    root = args.root.resolve()
    paths = ["crates/mprove/src/" + f + ".rs" for f in (
        "c3", "memwire", "memwire_stages", "memstages", "memstages_stages", "pcs", "state_continuity")]
    pattern = re.compile(r"challenge_field(?:256)?\s*\(|\btype K\s*=|\bfn (?:f_claim|col_claim|fresh_point|fresh_point_shout|fk256|f256_to_k)\b")
    files = []
    for path in paths:
        full = root / path
        data = full.read_bytes()
        hits = [{"line": i, "source": line.strip()} for i, line in enumerate(data.decode().splitlines(), 1)
                if pattern.search(line)]
        files.append({"path": path, "sha256": hashlib.sha256(data).hexdigest(), "hits": hits})
    result = {"source_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
              "scope": "lexical source inventory, includes reference/test paths; reachability and field entropy need independent review",
              "files": files}
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
