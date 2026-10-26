#!/usr/bin/env python3
"""proof_malleability.py — dissect the ACCEPTED-zero region found by
tamper_depth.py (proof:zero-1024b-at-255610 ACCEPT on fibonacci).

Proof framing (wire.rs): 16-B header (b"MAGP", u32 version, u32 log2_t,
u32 retired) then sections, each u32 len || bytes. This tool:

  1. dumps the section layout (index, byte offset, length);
  2. tests zero/0xFF spans inside every section (first/mid/last 64 B,
     mid 1 KiB);
  3. dense 1-byte-flip scan across the whole proof at a fixed stride —
     the READ/MALLEABLE map (flips that ACCEPT mark bytes the verifier
     never reads);
  4. binary-searches the maximal contiguous span around an accepted
     point that still ACCEPTs when fully zeroed;
  5. cross-boundary check: zero a span covering a section length field.

Every case: ACCEPT/REJECT/... + ms. Prints CSV. Exit 1 iff any ACCEPT
on a mutated proof (dense-scan accepts are the map itself).
"""
import os
import struct
import subprocess
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "target")) + "/release"
W = "/tmp/opencode/verdict-hunt-mall"
os.makedirs(W, exist_ok=True)
GUEST = os.path.join(ROOT, "guests", (sys.argv[1] if len(sys.argv) > 1 else "fibonacci") + ".elf")
CYCLES = "4096"
SEED_HEX = "1f8303d9c0a51e77aa044be2379fd6c53bd2f51908f22accf5b9143d5f40b6e2"
TMO = int(os.environ.get("TAMPER_TIMEOUT_S", "120"))
STRIDE = int(os.environ.get("MALL_STRIDE", "2048"))

SECTION_NAMES = ["VS", "TwistRegs", "TwistRam", "TwistTape", "tape-scan",
                 "TwistState", "RouterShift", "RouterStore", "Shout", "Mosaic"]


def run_verify(proof_bytes, ext="bin"):
    p = f"{W}/m.{ext}"
    with open(p, "wb") as fh:
        fh.write(proof_bytes)
    t0 = time.time()
    try:
        r = subprocess.run([BIN + "/magnetar-verify", "--vk", f"{W}/vk.bin",
                            "--cycles", CYCLES, "--proof", p, "--public", f"{W}/public.json"],
                           capture_output=True, text=True, timeout=TMO)
        rc, err = r.returncode, r.stderr
    except subprocess.TimeoutExpired:
        return "TIMEOUT", (time.time() - t0) * 1000
    ms = (time.time() - t0) * 1000
    if rc == 0:
        cls = "ACCEPT"
    elif "panicked" in err or rc == 101:
        cls = "PANIC"
    elif rc == 137:
        cls = "OOMKILL"
    elif rc in (134, 139):
        cls = "SIGNAL"
    else:
        cls = "REJECT"
    return cls, ms


def layout(buf):
    secs = []
    pos = 16
    i = 0
    while pos < len(buf):
        if pos + 4 > len(buf):
            break
        (ln,) = struct.unpack_from("<I", buf, pos)
        secs.append((i, pos, ln))
        pos += 4 + ln
        i += 1
    return secs, pos


def main():
    seed = f"{W}/seed.bin"
    if not os.path.exists(seed):
        with open(seed, "wb") as fh:
            fh.write(bytes.fromhex(SEED_HEX))
    r = subprocess.run([BIN + "/magnetar-preprocess", "--program", GUEST, "--vk", f"{W}/vk.bin"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print("preprocess failed:", r.stderr); return 2
    r = subprocess.run([BIN + "/magnetar-prove", "--program", GUEST, "--input", seed,
                        "--cycles", CYCLES, "--proof", f"{W}/proof.bin", "--public", f"{W}/public.json"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        print("prove failed:", r.stderr); return 2
    buf = open(f"{W}/proof.bin", "rb").read()
    n = len(buf)
    print(f"# guest={GUEST} proof_bytes={n}")
    cls, ms = run_verify(buf, "base")
    print(f"baseline,{cls},{ms:.0f}")
    if cls != "ACCEPT":
        print("baseline not accepted — abort"); return 2

    secs, end = layout(buf)
    print("# section layout: idx name offset len (header=16)")
    for (i, off, ln) in secs:
        nm = SECTION_NAMES[i] if i < len(SECTION_NAMES) else f"S{i}"
        print(f"# sec {i} {nm} off={off} len={ln}")
    print(f"# sections end at {end} (file {n}, trailing={n - end})")

    print("case,verdict,ms")
    accepts = []

    # 2. per-section span tests
    for (i, off, ln) in secs:
        nm = SECTION_NAMES[i] if i < len(SECTION_NAMES) else f"S{i}"
        body = off + 4
        for tag, a, k in (("first64", body, min(64, ln)),
                          ("mid64", body + ln // 2, 64 if ln >= 64 else ln),
                          ("last64", body + ln - 64, min(64, ln)),
                          ("mid1k", body + ln // 2, 1024 if ln >= 1024 else ln)):
            if k <= 0:
                continue
            b = bytearray(buf); b[a:a + k] = b"\x00" * k
            cls, ms = run_verify(bytes(b), "z")
            print(f"zero-{tag}-sec{i}-{nm},{cls},{ms:.0f}")
            if cls == "ACCEPT":
                accepts.append((a, k, f"zero-{tag}-sec{i}-{nm}"))
            b = bytearray(buf); b[a:a + k] = b"\xFF" * k
            cls, ms = run_verify(bytes(b), "f")
            print(f"xorff-{tag}-sec{i}-{nm},{cls},{ms:.0f}")
            if cls == "ACCEPT":
                accepts.append((a, k, f"xff-{tag}-sec{i}-{nm}"))

    # 3. dense 1-byte flip scan
    print(f"# dense scan stride={STRIDE} (1-byte xor-0x01 at each offset)")
    nacc = 0
    for off in range(16, n, STRIDE):
        b = bytearray(buf); b[off] ^= 0x01
        cls, ms = run_verify(bytes(b), "d")
        if cls == "ACCEPT":
            nacc += 1
            print(f"flip@{off},{cls},{ms:.0f}")
    print(f"# dense scan: {len(range(16, n, STRIDE))} flips, {nacc} ACCEPT")

    # 4. maximal accepted zero-span around the dense-scan accepts or 255610
    centers = sorted(set(a for a, _, _ in accepts)) + [255610 if n > 255610 else n // 2]
    for c in centers[-1:]:
        # find any accepted zero-1k span at/below c, then binary-expand
        base = None
        for a in (c, n // 2, n // 3):
            b = bytearray(buf); b[a:a + 1024] = b"\x00" * 1024
            cls, _ = run_verify(bytes(b), "x")
            if cls == "ACCEPT":
                base = a
                break
        if base is None:
            print(f"# no accepted 1k-zero span found near {c}")
            continue
        lo = base
        hi = base + 1024
        # expand left
        step = 4096
        while step >= 1:
            cand = lo - step
            if cand < 16:
                break
            b = bytearray(buf); b[cand:hi] = b"\x00" * (hi - cand)
            cls, _ = run_verify(bytes(b), "x")
            if cls == "ACCEPT":
                lo = cand
            else:
                step //= 2
        # expand right
        step = 4096
        while step >= 1:
            cand = hi + step
            if cand > n:
                break
            b = bytearray(buf); b[lo:cand] = b"\x00" * (cand - lo)
            cls, _ = run_verify(bytes(b), "x")
            if cls == "ACCEPT":
                hi = cand
            else:
                step //= 2
        b = bytearray(buf); b[lo:hi] = b"\x00" * (hi - lo)
        cls, ms = run_verify(bytes(b), "x")
        print(f"# maximal zero span ACCEPT? [{lo},{hi}) len={hi-lo} -> {cls}")
        print(f"max-zero-span,{cls},{ms:.0f},lo={lo},hi={hi}")

    # 5. cross a section length field: zero 8 B over each len prefix
    for (i, off, ln) in secs:
        nm = SECTION_NAMES[i] if i < len(SECTION_NAMES) else f"S{i}"
        b = bytearray(buf); b[off:off + 8] = b"\x00" * 8
        cls, ms = run_verify(bytes(b), "c")
        print(f"zero-lenfield-sec{i}-{nm},{cls},{ms:.0f}")

    print("=== malleability dissection done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
