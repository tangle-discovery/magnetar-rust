#!/usr/bin/env python3
"""Referee attack 1c: proof byte mutations. Flip one byte at many offsets
(header, uniform sweep, footer), append, truncate, splice, garbage.
Every mutation must be rejected (nonzero, no panic). Any accept = finding."""
import os, subprocess, sys

T = os.environ["CARGO_TARGET_DIR"] + "/release"
W = "/tmp/opencode/work/batch"
V = T + "/magnetar-verify"

def run(proofbytes, guest):
    p = "/tmp/opencode/work/batch/attack/mutproof.bin"
    open(p, "wb").write(proofbytes)
    r = subprocess.run([V, "--vk", f"{W}/vk-{guest}.bin", "--cycles", "4096",
                        "--proof", p, "--public", f"{W}/pub-{guest}.json"],
                       capture_output=True, text=True, cwd="/tmp/opencode/work/attack")
    panicked = "panicked" in r.stderr or r.returncode == 101
    return r.returncode, panicked, r.stderr.strip()[:120]

def offsets(n):
    s = set(range(0, min(64, n)))                      # full header
    s.update(range(max(0, n - 32), n))                 # full footer
    for k in range(257):                               # uniform sweep
        s.add(min(n - 1, k * (n - 1) // 256))
    for b in (64, 65, 66, 127, 128, 129, 255, 256, 257):  # early structure
        if b < n: s.add(b)
    return sorted(s)

def main():
    guests = sys.argv[1:] or ["fibonacci"]
    findings, panics = [], []
    total = 0
    for g in guests:
        pb = open(f"{W}/proof-{g}.bin", "rb").read()
        n = len(pb)
        for off in offsets(n):
            m = bytearray(pb); m[off] ^= 0xFF
            rc, pan, err = run(bytes(m), g)
            total += 1
            if rc == 0: findings.append((g, "flip", off))
            if pan: panics.append((g, "flip", off, rc, err))
        # appends / truncations / structural
        for extra in (b"\x00", b"\xff" * 8, os.urandom(64), os.urandom(4096)):
            rc, pan, err = run(pb + extra, g); total += 1
            if rc == 0: findings.append((g, "append", len(extra)))
            if pan: panics.append((g, "append", len(extra), err))
        for cut in (1, 2, 8, 16, 64, 1024, 4096):
            if cut < n:
                rc, pan, err = run(pb[:-cut], g); total += 1
                if rc == 0: findings.append((g, "truncate", cut))
                if pan: panics.append((g, "truncate", cut, err))
        # splices: swap two halves; zero a middle window; random bytes same length
        h = n // 2
        rc, pan, err = run(pb[h:] + pb[:h], g); total += 1
        if rc == 0: findings.append((g, "halves-swap", 0))
        if pan: panics.append((g, "halves-swap", err))
        m = bytearray(pb); m[n // 2:n // 2 + 64] = b"\x00" * 64
        rc, pan, err = run(bytes(m), g); total += 1
        if rc == 0: findings.append((g, "zero-window", n // 2))
        if pan: panics.append((g, "zero-window", err))
        rc, pan, err = run(os.urandom(n), g); total += 1
        if rc == 0: findings.append((g, "random-samelen", 0))
        if pan: panics.append((g, "random-samelen", err))
        rc, pan, err = run(b"", g); total += 1
        if rc == 0: findings.append((g, "empty", 0))
        if pan: panics.append((g, "empty", err))
        rc, pan, err = run(b"\x00" * 4096, g); total += 1
        if rc == 0: findings.append((g, "zeros4k", 0))
        if pan: panics.append((g, "zeros4k", err))
    print(f"proof mutations: {total} attempts over {len(guests)} guests")
    print(f"ACCEPTED: {findings if findings else 'NONE'}")
    print(f"PANICS: {panics if panics else 'NONE'}")
    return 1 if findings or panics else 0

if __name__ == "__main__":
    sys.exit(main())
