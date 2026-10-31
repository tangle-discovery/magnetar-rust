#!/usr/bin/env python3
"""Calibrate the anatomy ruler on a complete fixture and degraded inputs."""
import importlib.util
import struct
from pathlib import Path

spec = importlib.util.spec_from_file_location("anatomy", Path(__file__).with_name("proof-anatomy.py"))
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)


def u32(n):
    return struct.pack("<I", n)


def opening(l, root):
    lig = a.ligerito_parts(l - 7)["bytes"]
    rs = 256 * 32 + 96 * (l - 8) + 32
    return (bytes(32 if root else 0) + bytes(32 * (l + 1)) + u32(l)
            + bytes(96 * l) + u32(rs) + bytes(rs) + u32(lig) + bytes(lig))


def fixture():
    # ROM a=3,width=2^10 =>13 bits; RAM2^7 words =>13 bits.
    key = b"MAGV" + u32(1) + b"\x78\x00\x01" + bytes(64)
    key += u32(3) + u32(1024) + bytes(32) + u32(7) + bytes(36)
    rom = opening(13, False)
    mosaic = opening(20, True) + u32(len(rom)) + rom + opening(13, False)
    payloads = [b"a" * (i + 1) for i in range(9)] + [mosaic]
    empty_sc = u32(0) * 3
    twist = bytes(6 * 32) + u32(0) * 3 + empty_sc + u32(0) * 7
    for i in (1, 2, 4):
        payloads[i] = twist
    proof = b"MAGP" + u32(1) + u32(8) + u32(128)
    proof += b"".join(u32(len(x)) + x for x in payloads)
    return key, proof


def main():
    key, proof = fixture()
    result = a.analyze(proof, key)
    assert result["accounted_bytes"] == len(proof)
    assert result["sections"]["mosaic"]["bytes"] == sum(
        result["pcs_openings"][name]["bytes"] for name in ("g", "rom", "ram0")) + 4
    assert result["pcs_openings"]["ram0"]["ligerito"]["levels"][0]["queries"] == 8
    cases = {"omit_last_byte": (proof[:-1], key), "extra_byte": (proof + b"!", key),
             "blank": (b"", key), "verdict_text": (b"SOLVED", key),
             "missing_key": (proof, b""), "wrong_key_flag": (proof, key[:10] + b"\x00" + key[11:]),
             "wrong_geometry": (proof, key[:75] + u32(4) + key[79:]),
             "huge_length": (proof[:16] + u32(0xffffffff) + proof[20:], key)}
    rejected = 0
    for name, (p, k) in cases.items():
        try:
            a.analyze(p, k)
        except (ValueError, struct.error):
            rejected += 1
        else:
            raise AssertionError(f"degraded ruler case accepted: {name}")
    print(f"ANATOMY_RULER complete=1 degraded_rejected={rejected}/{len(cases)} accounted={len(proof)}")


if __name__ == "__main__":
    main()
