#!/usr/bin/env python3
"""deadbyte_map.py — close the accepted-zero question.

(1) hexdump the spots that accepted zeroing: if they are ALREADY zero,
    zeroing was a no-op and the 'acceptance' is correct behavior;
(2) random-fill map: overwrite 16 B with UNPREDICTABLE bytes at every
    256-B stride — ACCEPT marks bytes the verifier provably never reads
    (true dead bytes / malleable region); REJECT everywhere means the
    whole proof is live.
"""
import os
import random
import struct
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "target")) + "/release"
W = "/tmp/opencode/verdict-hunt-dead"
os.makedirs(W, exist_ok=True)
GUEST = os.path.join(ROOT, "guests", (sys.argv[1] if len(sys.argv) > 1 else "fibonacci") + ".elf")
CYCLES = "4096"
SEED_HEX = "1f8303d9c0a51e77aa044be2379fd6c53bd2f51908f22accf5b9143d5f40b6e2"
STRIDE = int(os.environ.get("DEAD_STRIDE", "256"))
rng = random.Random(0xDEAD00)


def verify(proof_bytes):
    p = f"{W}/m.bin"
    with open(p, "wb") as fh:
        fh.write(proof_bytes)
    try:
        r = subprocess.run([BIN + "/magnetar-verify", "--vk", f"{W}/vk.bin",
                            "--cycles", CYCLES, "--proof", p, "--public", f"{W}/public.json"],
                           capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    if r.returncode == 0:
        return "ACCEPT"
    if "panicked" in r.stderr or r.returncode == 101:
        return "PANIC"
    return "REJECT"


def main():
    seed = f"{W}/seed.bin"
    with open(seed, "wb") as fh:
        fh.write(bytes.fromhex(SEED_HEX))
    subprocess.run([BIN + "/magnetar-preprocess", "--program", GUEST, "--vk", f"{W}/vk.bin"],
                   capture_output=True, check=True)
    subprocess.run([BIN + "/magnetar-prove", "--program", GUEST, "--input", seed,
                    "--cycles", CYCLES, "--proof", f"{W}/proof.bin", "--public", f"{W}/public.json"],
                   capture_output=True, check=True)
    buf = open(f"{W}/proof.bin", "rb").read()
    n = len(buf)
    print(f"# guest={GUEST} proof_bytes={n} stride={STRIDE}")

    secs, pos = [], 16
    i = 0
    while pos + 4 <= n:
        (ln,) = struct.unpack_from("<I", buf, pos)
        secs.append((i, pos + 4, ln))
        pos += 4 + ln
        i += 1

    print("# (1) zero-spots content (32 B each):")
    for (i, body, ln) in secs:
        for tag, off in (("last64", body + ln - 64), ("mid64", body + ln // 2)):
            chunk = buf[off:off + 32]
            print(f"# s{i}-{tag} @{off}: {chunk.hex()}")
    for off in (254256,):
        if off + 32 <= n:
            print(f"# mosaic-3kspot @{off}: {buf[off:off+32].hex()}")

    print("# (2) random-16B-fill map:")
    accs = []
    ntested = 0
    for off in range(16, n - 16, STRIDE):
        b = bytearray(buf)
        b[off:off + 16] = bytes(rng.randrange(256) for _ in range(16))
        if verify(bytes(b)) == "ACCEPT":
            accs.append(off)
        ntested += 1
    print(f"# random-fill: {ntested} spans, {len(accs)} ACCEPT")
    if accs:
        runs = []
        s = p = accs[0]
        for o in accs[1:]:
            if o - p <= STRIDE:
                p = o
            else:
                runs.append((s, p + 16))
                s = p = o
        runs.append((s, p + 16))
        for (a, bnd) in runs:
            print(f"DEAD-RANGE [{a},{bnd}) len={bnd-a}")
    print("=== deadbyte map done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
