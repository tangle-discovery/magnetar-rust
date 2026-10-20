#!/usr/bin/env python3
"""Referee finding 3 rerun: vk byte mutations against the jailed verifier.

Before the fix (rc7): corrupt vk bytes 75-78 (log_rows_rom) and 115-118
(log_words_ram) PANICKED the jailed verifier (marith/src/layout.rs:385
"micro-pc width sanity" and mpcs/src/params.rs:217 "outside the proven
envelope" asserts; exit 101 + panic message).

After the fix: every corrupt vk is a CLEAN reject — exit nonzero, no panic
message — via Vk::check_c3 on the C3 path. Sweeps all 155 vk bytes x 7
mutation values plus truncations/extensions against a live honest proof.
The unmutated vk must still verify (sanity control)."""
import os, subprocess, sys

T = os.environ["CARGO_TARGET_DIR"] + "/release"
W = "/tmp/opencode/work/batch"
V = T + "/magnetar-verify"
VALUES = [0x00, 0x01, 0x02, 0x7F, 0x80, 0xFE, 0xFF]
P = "/tmp/opencode/work/batch/attack/mutvk.bin"

def run(vk_bytes, guest):
    os.makedirs(os.path.dirname(P), exist_ok=True)
    open(P, "wb").write(vk_bytes)
    r = subprocess.run([V, "--vk", P, "--cycles", "4096",
                        "--proof", f"{W}/proof-{guest}.bin",
                        "--public", f"{W}/pub-{guest}.json"],
                       capture_output=True, text=True, cwd="/tmp/opencode/work/attack")
    panicked = "panicked" in r.stderr or r.returncode == 101
    return r.returncode, panicked, r.stderr.strip()[:120]

def main():
    guests = sys.argv[1:] or ["fibonacci"]
    findings, panics = [], []
    total = 0
    for g in guests:
        vk = open(f"{W}/vk-{g}.bin", "rb").read()
        rc, pan, err = run(vk, g)  # sanity: the honest key verifies
        if rc != 0 or pan:
            print(f"SANITY FAIL: unmutated vk-{g} rc={rc} pan={pan} {err}")
            return 1
        for off in range(len(vk)):
            for m in VALUES:
                if vk[off] == m:
                    continue
                b = bytearray(vk); b[off] = m
                rc, pan, err = run(bytes(b), g)
                total += 1
                if rc == 0:
                    findings.append((g, "flip", off, m))
                if pan:
                    panics.append((g, "flip", off, m, rc, err))
        for cut in (1, 4, 16, 64, 154):
            rc, pan, err = run(vk[:-cut], g); total += 1
            if rc == 0: findings.append((g, "truncate", cut))
            if pan: panics.append((g, "truncate", cut, err))
        for extra in (b"\x00", b"\xff" * 4, os.urandom(32)):
            rc, pan, err = run(vk + extra, g); total += 1
            if rc == 0: findings.append((g, "append", len(extra)))
            if pan: panics.append((g, "append", len(extra), err))
    print(f"vk mutations: {total} attempts over {len(guests)} guests")
    print(f"ACCEPTED: {findings if findings else 'NONE'}")
    print(f"PANICS: {panics if panics else 'NONE'}")
    return 1 if findings or panics else 0

if __name__ == "__main__":
    sys.exit(main())
