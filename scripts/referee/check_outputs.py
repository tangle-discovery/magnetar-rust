#!/usr/bin/env python3
"""Referee item 2: prover outputs vs independent commission-text models."""
import json, os, subprocess, sys
sys.path.insert(0, os.path.dirname(__file__))
from models import MODELS

T = os.environ["CARGO_TARGET_DIR"] + "/release"
SRC = "/tmp/opencode/rc7"
W = "/tmp/opencode/work/models"
os.makedirs(W, exist_ok=True)

SEEDS = {
    "fibonacci": 5, "hot-cell-increment": 5, "stream-copy": 5, "pointer-chase": 5,
    "binary-search": 5, "radix-sort-u64": 5, "lz4-decode": 5, "varint-decode": 5,
    "sha256": 5, "keccak-f1600": 3, "sha256-merkle-path": 3,
}

def main():
    bad = []
    for name, n in SEEDS.items():
        for k in range(n):
            seed = os.urandom(32)
            open(f"{W}/seed.bin", "wb").write(seed)
            r = subprocess.run([T + "/magnetar-prove", "--program", f"{SRC}/guests/{name}.elf",
                                "--input", f"{W}/seed.bin", "--cycles", "4096",
                                "--proof", f"{W}/p.bin", "--public", f"{W}/pub.json"],
                               capture_output=True, text=True)
            if r.returncode != 0:
                bad.append((name, k, "PROVE-FAIL", r.stderr.strip()[:100])); continue
            pub = json.load(open(f"{W}/pub.json"))
            if pub["input"] != seed.hex():
                bad.append((name, k, "INPUT-MISMATCH", pub["input"]))
            want = MODELS[name](seed).hex()
            if pub["output"] != want:
                bad.append((name, k, "OUTPUT-MISMATCH", f"got {pub['output']} want {want}"))
        print(f"{name}: {n} seeds -> {'OK' if not any(b[0]==name for b in bad) else 'FAIL'}", flush=True)
    print("\nMISMATCHES:", bad if bad else "NONE")

if __name__ == "__main__":
    main()
