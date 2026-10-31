#!/usr/bin/env python3
"""Account C3 proof bytes without executing the prover or trusting its verdict.

This is a structural measurement, not proof verification. The caller must run
the native verifier separately. Codec authority: mprove/{wire,c3,pcs}.rs and
mpcs/{params,evalarg,ringswitch}.rs at the recorded source commit.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

SECTIONS = ("vs", "registers", "ram", "tape", "scan", "state", "shift", "store", "shout", "mosaic")


class Reader:
    def __init__(self, data):
        self.data, self.pos = data, 0

    def take(self, count):
        if count < 0 or count > len(self.data) - self.pos:
            raise ValueError("truncated field or section")
        start = self.pos
        self.pos += count
        return self.data[start:self.pos]

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def done(self):
        if self.pos != len(self.data):
            raise ValueError("unaccounted trailing bytes")


def schedule(n, queries=149, rate_log=3):
    if not 6 <= n <= 36:
        raise ValueError("PCS log-length outside source envelope")
    candidates = []

    def extend(dims):
        previous = dims[-1][0]
        for nu in range(3, 6):
            trial = dims + [(previous - nu, nu)]
            if previous - nu <= 15:
                candidates.append(trial)
            else:
                extend(trial)

    for nu in range(6, 9):
        if nu <= n:
            if n - nu <= 12:
                candidates.append([(n - nu, nu)])
            else:
                extend([(n - nu, nu)])
    candidates = [d for d in candidates if len(d) <= (4 if n >= 34 else 3)]

    def modeled(dims):
        # Selection deliberately matches the source's *unclamped* model.
        return sum(queries * ((16 << (nu + (i > 0))) + 32 * (mu + rate_log))
                   for i, (mu, nu) in enumerate(dims)) + 96 * dims[0][0] + 32 * len(dims)

    return min(candidates, key=lambda d: (modeled(d), d))


def ligerito_parts(n, queries=149, rate_log=3):
    dims = schedule(n, queries, rate_log)
    rows, paths, levels = 0, 0, []
    for i, (mu, nu) in enumerate(dims):
        count = min(queries, 1 << (mu + rate_log))
        row = count * (1 << (nu + (i > 0))) * 16
        path = count * (mu + rate_log) * 32
        levels.append({"mu": mu, "nu": nu, "queries": count,
                       "row_bytes": row, "path_bytes": path})
        rows += row
        paths += path
    parts = {"roots": 32 * (len(dims) - 1), "rows": rows, "paths": paths,
             "rounds": 96 * dims[0][0], "terminal": 32}
    return {"log_elements": n, "dims": dims, "levels": levels,
            "parts": parts, "bytes": sum(parts.values())}


def opening(reader, log_bits, has_root):
    start = reader.pos
    reader.take(32 if has_root else 0)
    reader.take(32 * (log_bits + 1))  # r_G and v_G
    rounds = reader.u32()
    if rounds != log_bits:
        raise ValueError("batch round count differs from geometry")
    reader.take(96 * rounds)
    rs_len = reader.u32()
    expected_rs = 256 * 32 + 96 * (log_bits - 8) + 32
    if rs_len != expected_rs:
        raise ValueError("ring-switch length differs from geometry")
    reader.take(rs_len)
    lig_len = reader.u32()
    lig = ligerito_parts(log_bits - 7)
    if lig_len != lig["bytes"]:
        raise ValueError("Ligerito length differs from schedule")
    reader.take(lig_len)
    size = reader.pos - start
    parts = {"commitment": 32 if has_root else 0,
             "batch_point_value": 32 * (log_bits + 1), "length_fields": 12,
             "batch_rounds": rounds * 96, "ring_switch": rs_len,
             "ligerito": lig_len}
    if sum(parts.values()) != size:
        raise ValueError("opening byte conservation failed")
    return {"bytes": size, "log_bits": log_bits, "parts": parts, "ligerito": lig}


def twist_parts(data):
    """Source948144a memwire codec: values already occupy32B on the wire."""
    r = Reader(data)
    parts = {"lengths_flags_ids": 0, "points": 0, "values": 0,
             "sumcheck_round_fields": 0, "sumcheck_claim_fields": 0}

    def count():
        parts["lengths_flags_ids"] += 4
        return r.u32()

    def fields(n, category):
        r.take(32 * n)
        parts[category] += 32 * n

    def vector(category):
        fields(count(), category)

    def sc():
        for _ in range(count()):
            fields(count(), "sumcheck_round_fields")
        for _ in range(count()):
            count()  # claim id
            fields(1, "sumcheck_claim_fields")
        vector("points")  # echoed rho

    fields(6, "points")
    vector("points")
    vector("values")
    for _ in range(count()):
        sc()  # I2
    sc()  # I3
    for _ in range(count()):
        sc()  # I1
    vector("values")  # RAM0 iota
    for _ in range(count()):
        vector("values")  # per-port incw bits
    flag_offset = r.pos
    flag = count()
    if flag not in (0, 1):
        raise ValueError("noncanonical fresh-point flag")
    if flag:
        fields(6, "points")
        vector("points")
        fields(65, "values")
    for _ in range(count()):
        for _ in range(count()):
            nr = count()
            fields(2 * nr, "points")  # r,r_prime
            fields(1, "values")  # big_C
            sc()
    for _ in range(count()):
        for _ in range(count()):
            sc()  # nonempty
    for _ in range(count()):
        vector("points")  # gamma
        vector("values")  # bits
        sc()
    r.done()
    if sum(parts.values()) != len(data):
        raise ValueError("Twist byte conservation failed")
    return {"bytes": len(data), "parts": parts,
            "fresh_flag": {"offset": flag_offset, "value": flag}}


def analyze(proof, key):
    vk = Reader(key)
    if vk.take(4) != b"MAGV" or vk.u32() != 1 or len(key) != 155:
        raise ValueError("unsupported verifying-key framing")
    vk.take(2)
    if vk.take(1) != b"\x01":
        raise ValueError("requires Construction3 key")
    vk.take(64)
    a_rom, cols = vk.u32(), vk.u32()
    vk.take(32)
    log_ram = vk.u32()
    vk.take(36)
    vk.done()
    if not 1 <= a_rom <= 30 or cols == 0 or not 7 <= log_ram <= 34:
        raise ValueError("unsupported key geometry")
    rom_bits = max(13, a_rom + (cols - 1).bit_length())
    ram_bits = log_ram + 6
    r = Reader(proof)
    if r.take(4) != b"MAGP" or r.u32() != 1:
        raise ValueError("unsupported proof framing")
    log_t, retired = r.u32(), r.u32()
    payloads, sections = {}, {}
    for name in SECTIONS:
        length = r.u32()
        offset = r.pos
        payloads[name] = r.take(length)
        sections[name] = {"offset": offset, "bytes": length, "frame_bytes": 4}
    r.done()
    choices = []
    for l in range(13, 44):
        try:
            m = Reader(payloads["mosaic"])
            g = opening(m, l, True)
            rom_len = m.u32()
            rom = Reader(m.take(rom_len))
            rom_open = opening(rom, rom_bits, False)
            rom.done()
            ram_open = opening(m, ram_bits, False)
            m.done()
            choices.append({"g": g, "rom": rom_open, "ram0": ram_open,
                            "rom_length_field": 4})
        except ValueError:
            pass
    if len(choices) != 1:
        raise ValueError(f"Mosaic geometry has {len(choices)} consistent parses")
    pcs = choices[0]
    accounted = 16 + sum(s["bytes"] + s["frame_bytes"] for s in sections.values())
    if accounted != len(proof):
        raise ValueError("proof byte conservation failed")
    return {"proof_bytes": len(proof), "proof_kib": len(proof) / 1024,
            "paper_bar_bytes": 599 * 1024, "ratio_to_599kib": len(proof) / (599 * 1024),
            "header_bytes": 16, "section_frame_bytes": 40,
            "accounted_bytes": accounted, "log_t": log_t, "retired": retired,
            "sections": sections, "pcs_openings": pcs,
            "twist_codecs": {name: twist_parts(payloads[name]) for name in ("registers", "ram", "scan")},
            "status": "structural accounting only; native verification recorded separately"}


def file_receipt(path):
    data = Path(path).read_bytes()
    return {"path": str(path), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("proof", type=Path)
    p.add_argument("vk", type=Path)
    p.add_argument("--source", required=True)
    p.add_argument("--bind", action="append", default=[], type=Path,
                   help="also hash an ELF, input, public JSON, native binary or log")
    args = p.parse_args()
    result = analyze(args.proof.read_bytes(), args.vk.read_bytes())
    result["source"] = args.source
    result["receipts"] = [file_receipt(f) for f in [args.proof, args.vk, *args.bind]]
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
