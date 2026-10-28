#!/usr/bin/env python3
"""Disjoint C3 wire spans; this instrument does not verify proofs or soundness.

Use the geometry from the recorded source, never a requested cycle count.
The G, ROM and RAM0 openings share a container but have separate byte costs.
"""

import argparse
import hashlib
import json
from pathlib import Path
import struct


SECTIONS = ("VS", "TwistRegs", "TwistRam", "TwistTape", "TapeScan",
            "TwistState", "RouterShift", "RouterStore", "Shout", "Mosaic")


class WireError(ValueError):
    pass


class Cursor:
    def __init__(self, data, start=0, end=None, spans=None):
        self.data, self.pos = data, start
        self.end = len(data) if end is None else end
        self.spans = [] if spans is None else spans

    def take(self, count, name):
        if count < 0 or count > self.end - self.pos:
            raise WireError(f"{name}: truncated at {self.pos}, need {count}")
        start = self.pos
        self.pos += count
        if count:
            self.spans.append({"name": name, "offset": start, "bytes": count})
        return self.data[start:self.pos]

    def u32(self, name):
        return struct.unpack("<I", self.take(4, name))[0]

    def blob(self, name):
        self.take(self.u32(name + ".length"), name)

    def done(self, name):
        if self.pos != self.end:
            raise WireError(f"{name}: trailing bytes at {self.pos}")


def opening(c, name, variables, commitment=False):
    if not 1 <= variables <= 64:
        raise WireError(f"{name}: unsupported geometry")
    start = c.pos
    if commitment:
        c.take(32, name + ".commitment")
    c.take(variables * 32, name + ".batch.point")
    c.take(32, name + ".batch.value")
    rounds = c.u32(name + ".batch.round_count")
    if rounds != variables:
        raise WireError(f"{name}: {rounds} batch rounds != {variables} variables")
    c.take(rounds * 96, name + ".batch.messages")
    c.blob(name + ".ringswitch")
    c.blob(name + ".ligerito")
    return c.pos - start


def anatomy(proof, vk, g_variables):
    if len(vk) != 155 or vk[:8] != b"MAGV\x01\x00\x00\x00" or vk[10] != 1:
        raise WireError("expected C3 v1 155-byte key")
    rom_rows, rom_cols = struct.unpack_from("<II", vk, 75)
    ram_words = struct.unpack_from("<I", vk, 115)[0]
    if not 1 <= rom_rows <= 30 or not rom_cols or not 7 <= ram_words <= 34:
        raise WireError("unsupported key geometry")
    rom_variables = max(13, rom_rows + (rom_cols - 1).bit_length())
    ram_variables = ram_words + 6
    c = Cursor(proof)
    if c.take(8, "header.magic_version") != b"MAGP\x01\x00\x00\x00":
        raise WireError("expected MAGP v1")
    log_t, retired = c.u32("header.log_t"), c.u32("header.retired")
    if not 0 <= log_t <= 32 or retired > 1 << log_t:
        raise WireError("invalid trace geometry")
    sections = []
    for name in SECTIONS:
        length = c.u32(name + ".length")
        start, end = c.pos, c.pos + length
        if end > c.end:
            raise WireError(name + ": truncated section")
        if name != "Mosaic":
            c.take(length, name)
        else:
            sub = Cursor(proof, start, end, c.spans)
            opening(sub, "Mosaic.G", g_variables, True)
            rom_len = sub.u32("Mosaic.frame.rom_length")
            rom_end = sub.pos + rom_len
            if rom_end > end:
                raise WireError("ROM extends beyond Mosaic")
            rom = Cursor(proof, sub.pos, rom_end, c.spans)
            opening(rom, "Mosaic.ROM", rom_variables)
            rom.done("ROM")
            sub.pos = rom_end
            opening(sub, "Mosaic.RAM0", ram_variables)
            sub.done("Mosaic")
            c.pos = end
        sections.append({"name": name, "offset": start, "payload_B": length})
    c.done("proof")
    position = 0
    for span in c.spans:
        if span["offset"] != position:
            raise WireError(f"accounting overlap/gap at {position}")
        position += span["bytes"]
    if position != len(proof):
        raise WireError("span sum differs from file length")
    totals = {}
    for prefix in ("Mosaic.G.", "Mosaic.ROM.", "Mosaic.RAM0.", "Mosaic.frame."):
        totals[prefix[:-1]] = sum(s["bytes"] for s in c.spans if s["name"].startswith(prefix))
    return {"total_B": len(proof), "padded_cycles": 1 << log_t,
            "retired_cycles": retired, "g_variables_supplied": g_variables,
            "rom_variables_from_vk": rom_variables, "ram_variables_from_vk": ram_variables,
            "sections": sections, "opening_container_B": totals, "spans": c.spans,
            "verification": "UNKNOWN: byte accounting is not cryptographic verification",
            "actual_full_union_security": "UNKNOWN: audit actual fields, queries and transcript"}


def identity(path):
    data = path.read_bytes()
    return {"path": str(path), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--proof", type=Path, required=True)
    p.add_argument("--vk", type=Path, required=True)
    p.add_argument("--g-variables", type=int, required=True)
    for name in ("elf", "input", "public", "native-log", "native-metadata"):
        p.add_argument("--" + name, type=Path)
    a = p.parse_args()
    report = anatomy(a.proof.read_bytes(), a.vk.read_bytes(), a.g_variables)
    report["artifacts"] = {k: identity(v) for k, v in vars(a).items() if isinstance(v, Path)}
    report["build_binary_identity"] = "UNKNOWN unless preserved by the native receipt"
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (WireError, OSError) as exc:
        raise SystemExit(f"REJECT: {exc}")
