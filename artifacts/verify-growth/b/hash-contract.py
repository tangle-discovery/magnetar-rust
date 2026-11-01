#!/usr/bin/env python3
"""Contract arithmetic only; no universal instruction lower bound."""
import hashlib, json, pathlib
root = pathlib.Path(__file__).resolve().parents[3]
guest = root / "guests/src/sha256-merkle-path/main.rs"
seed = bytes(range(32))
a = int.from_bytes(seed[:8], "little")
def blocks(n):
    return (n + 9 + 63) // 64
h = hashlib.sha256(seed).digest()
rows = []
for i in range(4):
    s = hashlib.sha256(seed + bytes([i])).digest()
    h = hashlib.sha256(s+h if (a >> i)&1 else h+s).digest()
    depth = i+1
    rows.append({"depth":depth, "hash_calls":1+2*depth,
                 "compression_blocks_naive_standard_padding":blocks(32)+depth*(blocks(33)+blocks(64)),
                 "seed_hex":seed.hex(), "output_hex":h.hex()})
print(json.dumps({"scope":"SHA256 input block count; does not prove an RV64I instruction minimum or rule out shared computations",
                  "fixed_contract_depth":2, "rows":rows}, indent=2))

