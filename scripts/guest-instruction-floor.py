#!/usr/bin/env python3
"""Retired-instruction evidence for the two workloads that cannot halt inside a
4,096-instruction request in plain RV64I: measure each delivered guest with the
workspace's standalone RV64I runner on fresh seeds, and print the per-round
operation accounting that bounds any plain-RV64I implementation from below.
Rerun: python3 scripts/guest-instruction-floor.py   (needs cargo build --release)"""
import os, re, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
RVRUN = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "release" / "rvrun"
N = int(sys.argv[1]) if len(sys.argv) > 1 else 5

def retired(elf, seed):
    p = subprocess.run([str(RVRUN), str(elf), seed.hex(), "--cycles", str(1 << 20)], capture_output=True, text=True)
    m = re.search(r"cycles:\s*(\d+)", p.stdout + p.stderr)
    if not m:
        sys.exit(f"rvrun gave no retired count for {elf}: {p.stdout[-200:]} {p.stderr[-200:]}")
    return int(m.group(1))

for name in ("keccak-f1600", "sha256-merkle-path", "sha256"):
    counts = [retired(ROOT / "guests" / f"{name}.elf", os.urandom(32)) for _ in range(N)]
    verdict = ">" if min(counts) > 4096 else "<="
    print(f"{name}: retired min {min(counts)} max {max(counts)} over {N} fresh seeds {verdict} 4096")

# Keccak-f[1600], one round, 64-bit lanes, plain RV64I (no rotate instruction):
theta_c = 20      # C[x] = XOR of five lanes: 5 columns x 4 XOR
theta_rot = 5 * 3 # ROT(C[x+1],1): srli + slli + or, five times
theta_d = 5       # D[x] = C[x-1] ^ ROT(...)
theta_apply = 25  # A[x,y] ^= D[x]
rho = 24 * 3      # 24 nonzero rotations, 3 instructions each
chi = 25 * 2      # per lane one AND and one XOR; the 25 NOTs collapse to one with lane complementing
chi_not = 1
iota = 1          # one XOR with the round constant (constant load counted below)
per_round = theta_c + theta_rot + theta_d + theta_apply + rho + chi + chi_not + iota
io = 4 * 3 + 25 * 4 + 21 + 24  # input ECALLs, 25 output ECALLs (mv/li/li/ecall), lane zeroing, 24 constant loads
print(f"FLOOR keccak-f1600 >= 24*{per_round} + {io} = {24 * per_round + io} > 4096 (theta {theta_c + theta_rot + theta_d + theta_apply}, rho {rho}, chi {chi + chi_not}, iota {iota} per round)")
# SHA-256 Merkle path: seven compressions (SHA256(seed); per level SHA256(seed||i) one block, SHA256(64 bytes) two blocks).
round_min = 2 * (3 * 3 + 2) + 3 + 3 + 6   # two big sigmas (3 rotates of 3 + 2 XOR), Ch, Maj, additions
sched_min = 48 * (2 * (2 * 3 + 1 + 2) + 3)  # 48 schedule words: two small sigmas and three additions
compression = 64 * round_min + sched_min
print(f"FLOOR sha256-merkle-path >= 7 compressions x (64 x {round_min} + {sched_min}) = {7 * compression} > 4096; one compression alone >= {compression}")
