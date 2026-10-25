#!/usr/bin/env python3
"""forge_matrix.py — the decisive test of the ACCEPTED-zero-region finding.

tamper_depth/proof_malleability measured: zeroing 64 B..3 KiB spans at
scattered offsets in an HONEST proof still ACCEPTS (fibonacci: VS-last64,
TwistRam-mid64, tape-scan-mid64, TwistState-last64, RouterShift-mid64/
last64, RouterStore-mid64/last64, and a 3,048 B span [254256,257304) in
Mosaic). 0xFF fills reject (non-canonical fields); single-byte flips
reject. Hypothesis: all-zero is a CANONICAL encoding of 0, and zeroed
claims collapse some verifier checks to 0 == 0.

THE DECISIVE QUESTION: does a zeroed proof still BIND its statement?
For each accepted-zero mutant, verify with a TAMPERED public.json
(output bit flipped / input bit flipped / program bit flipped).
ACCEPT there = FORGERY (a proof that attests ANY output) — a soundness
break, not just malleability.

Also: which sections can be WHOLLY zeroed; the minimal accepted
zero-span; and whether zeroing changes what the verifier checks
(timing signature).

usage: forge_matrix.py [guest]     exit 1 iff any forgery succeeds
"""
import json
import os
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "target")) + "/release"
W = "/tmp/opencode/verdict-hunt-forge"
os.makedirs(W, exist_ok=True)
GUEST = os.path.join(ROOT, "guests", (sys.argv[1] if len(sys.argv) > 1 else "fibonacci") + ".elf")
CYCLES = "4096"
SEED_HEX = "1f8303d9c0a51e77aa044be2379fd6c53bd2f51908f22accf5b9143d5f40b6e2"
TMO = 120

forged = []


def verify(proof_bytes, pub_path):
    p = f"{W}/m.bin"
    with open(p, "wb") as fh:
        fh.write(proof_bytes)
    t0 = time.time()
    try:
        r = subprocess.run([BIN + "/magnetar-verify", "--vk", f"{W}/vk.bin",
                            "--cycles", CYCLES, "--proof", p, "--public", pub_path],
                           capture_output=True, text=True, timeout=TMO)
        rc, err = r.returncode, r.stderr
    except subprocess.TimeoutExpired:
        return "TIMEOUT", 0
    ms = (time.time() - t0) * 1000
    if rc == 0:
        return "ACCEPT", ms
    if "panicked" in err or rc == 101:
        return "PANIC", ms
    return "REJECT", ms


def pub_variant(base, kind):
    d = json.loads(open(base).read())
    if kind == "out-bit":
        b = bytearray(bytes.fromhex(d["output"])); b[0] ^= 1
        d["output"] = b.hex()
    elif kind == "in-bit":
        b = bytearray(bytes.fromhex(d["input"])); b[0] ^= 1
        d["input"] = b.hex()
    elif kind == "prog-bit":
        b = bytearray(bytes.fromhex(d["program"])); b[0] ^= 1
        d["program"] = b.hex()
    elif kind == "out-zero":
        d["output"] = "00" * len(bytes.fromhex(d["output"]))
    else:
        raise ValueError(kind)
    p = f"{W}/pub-{kind}.json"
    with open(p, "w") as fh:
        json.dump(d, fh)
    return p


def main():
    seed = f"{W}/seed.bin"
    with open(seed, "wb") as fh:
        fh.write(bytes.fromhex(SEED_HEX))
    r = subprocess.run([BIN + "/magnetar-preprocess", "--program", GUEST, "--vk", f"{W}/vk.bin"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    r = subprocess.run([BIN + "/magnetar-prove", "--program", GUEST, "--input", seed,
                        "--cycles", CYCLES, "--proof", f"{W}/proof.bin", "--public", f"{W}/public.json"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    buf = open(f"{W}/proof.bin", "rb").read()
    n = len(buf)
    print(f"# guest={GUEST} proof_bytes={n}")

    # accepted-zero spots from the round-2 dissection (fibonacci offsets
    # recomputed here from the section layout so this works on any guest)
    import struct
    secs, pos = [], 16
    i = 0
    while pos + 4 <= n:
        (ln,) = struct.unpack_from("<I", buf, pos)
        secs.append((i, pos + 4, ln))
        pos += 4 + ln
        i += 1
    spots = []
    for (i, body, ln) in secs:
        spots.append((f"s{i}-last64", body + ln - 64, 64))
        spots.append((f"s{i}-mid64", body + ln // 2, 64))
    spots.append(("mosaic-3k", 254256, 3048))

    print("spot,zero-alone,tamper,verdict,ms,forged")
    for name, off, k in spots:
        if off < 16 or off + k > n:
            continue
        z = bytearray(buf); z[off:off + k] = b"\x00" * k
        z = bytes(z)
        cls0, ms0 = verify(z, f"{W}/public.json")
        if cls0 != "ACCEPT":
            print(f"{name},{cls0},-,-,{ms0:.0f},-")
            continue
        # the zeroed proof accepts alone: now attack the statement
        for tamper in ("out-bit", "in-bit", "prog-bit", "out-zero"):
            cls, ms = verify(z, pub_variant(f"{W}/public.json", tamper))
            f = "YES" if cls == "ACCEPT" else ""
            if cls == "ACCEPT":
                forged.append((name, tamper))
            print(f"{name},ACCEPT,{tamper},{cls},{ms:.0f},{f}")

    # controls: honest proof + tampered publics must REJECT
    print("# controls (honest proof + tamper):")
    for tamper in ("out-bit", "in-bit", "prog-bit"):
        cls, ms = verify(buf, pub_variant(f"{W}/public.json", tamper))
        print(f"control,{tamper},{cls},{ms:.0f}")

    # whole-section zeroing
    print("# whole-section zero:")
    for (i, body, ln) in secs:
        z = bytearray(buf); z[body:body + ln] = b"\x00" * ln
        cls, ms = verify(bytes(z), f"{W}/public.json")
        print(f"sec{i}-allzero,{cls},{ms:.0f}")

    print(f"=== forge matrix done: {len(forged)} forgeries")
    for f in forged:
        print("FORGERY", f)
    return 1 if forged else 0


if __name__ == "__main__":
    sys.exit(main())
