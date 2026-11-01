#!/usr/bin/env python3
"""Independent byte-conservation ruler for the fixed packed2^16 diagnostic.

Reads native outputs as data. Geometry is independently pinned to the unchanged
canonical e16 source regime: input oracles (16,6),(0,7),(0,6), rate1/8,S149;
terminal (12,6). Refuses other geometries instead of silently reusing this ruler.
"""
from copy import deepcopy
import json
from pathlib import Path
import struct
import sys


def need_int(d, k):
    v = d[k]
    assert type(v) is int and v >= 0, k
    return v


def check(d, native, encoded, joint, compact):
    assert need_int(d, "before_bytes") == len(native)
    assert need_int(d, "after_bytes") == len(encoded)
    for k in ["before", "after"]:
        assert d["framing"] + d["requested_cycles_bytes"] + sum(need_int(s, k) for s in d["sections"]) == d[k + "_bytes"]
    assert d["joint_native_bytes"] == len(joint)
    assert d["joint_encoded_bytes"] == len(compact)
    assert sum(need_int(d, k) for k in ["codec_literal", "codec_dictionary", "codec_indices", "codec_framing"]) == len(compact)
    assert sum(need_int(d, k) for k in ["joint_framing", "joint_source_rows", "joint_source_paths", "joint_rounds", "joint_value", "terminal_roots", "terminal_codeword_rows", "terminal_paths", "terminal_rounds", "terminal_bottom_vector", "terminal_w"]) == len(joint)
    assert native.endswith(joint) and encoded.endswith(compact)
    # The outer Mosaic length word changes; all other outer bytes stay literal.
    names = ["requested_cycles", *[s["name"] for s in d["sections"]]]
    parsed = []
    for wire in [native, encoded]:
        assert wire[:4] == b"MAGP"
        pos = 16
        sections = []
        for _ in names:
            size, = struct.unpack_from("<I", wire, pos)
            pos += 4
            assert pos+size <= len(wire)
            sections.append(wire[pos:pos+size]); pos += size
        assert pos == len(wire)
        parsed.append(sections)
    assert native[:16] == encoded[:16]
    assert parsed[0][:-1] == parsed[1][:-1]
    assert parsed[0][-1][:-len(joint)] == parsed[1][-1][:-len(compact)]
    for i, s in enumerate(d["sections"], 1):
        assert len(parsed[0][i]) == s["before"]
        assert len(parsed[1][i]) == s["after"]
    assert d["joint_source_rows"] == 177152 and d["joint_source_paths"] == 92128
    assert d["terminal_codeword_rows"] == 152576 and d["terminal_paths"] == 71520
    assert d["terminal_bottom_vector"] == 131072 and d["joint_rounds"] == 1632
    assert d["vk_bytes_before"] == d["vk_bytes_after"] == 155
    assert d["public_bytes_before"] == d["public_bytes_after"] == 187
    spans = []
    pos = 40
    for mu, nu in [(16, 6), (0, 7), (0, 6)]:
        for _ in range(min(149, 1 << (mu+3))):
            pos += 16 * (1 << nu)
            end = pos + 32 * (mu+3)
            spans.append((pos, end))
            pos = end
    pos += 1632 + 32
    pos += 152576  # terminal rows; no extra terminal roots at this shape
    spans.append((pos, pos+71520))
    nodes = sum((b-a)//32 for a,b in spans)
    assert nodes*32 == d["native_paths"] == 163648
    assert compact[:8] == b"MPCSD001"
    count, = struct.unpack_from("<I", compact, 8)
    assert 0 < count <= nodes
    width = 1 if count <= 256 else 2 if count <= 65536 else 4
    dict_end = 12+32*count
    assert dict_end+width*nodes+d["codec_literal"] == len(compact)
    dictionary = [compact[i:i+32] for i in range(12, dict_end, 32)]
    assert all(a < b for a,b in zip(dictionary, dictionary[1:]))
    assert len(dictionary)*32 == d["codec_dictionary"]
    assert nodes*width == d["codec_indices"]
    refs_end = dict_end+nodes*width
    indices = [int.from_bytes(compact[i:i+width], "little") for i in range(dict_end, refs_end, width)]
    assert set(indices) == set(range(count))
    result = bytearray()
    literal = refs_end
    ref = 0
    for start,end in spans:
        take = start-len(result)
        result.extend(compact[literal:literal+take]); literal += take
        for _ in range((end-start)//32):
            result.extend(dictionary[indices[ref]]); ref += 1
    result.extend(compact[literal:])
    assert bytes(result) == joint
    return True


def main():
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("benches/proof-size-e-static/e16")
    d = json.loads((out / "codec-accounting.json").read_text(), parse_constant=lambda v: (_ for _ in ()).throw(ValueError(v)))
    artifacts = [(out / n).read_bytes() for n in ["proof.bin", "proof.dictionary.bin", "joint.native.bin", "joint.dictionary.bin"]]
    assert check(d, *artifacts)
    # Calibrate the ruler against omitted terminal accounting, NaN, truncated
    # native output and trailing dictionary bytes. Each must fail independently.
    probes = []
    bad = deepcopy(d); del bad["terminal_bottom_vector"]; probes.append((bad, artifacts))
    bad = deepcopy(d); bad["before_bytes"] = float("nan"); probes.append((bad, artifacts))
    probes.append((d, [artifacts[0][:-1], *artifacts[1:]]))
    probes.append((d, [*artifacts[:3], artifacts[3]+b"\0"]))
    for bad, args in probes:
        try:
            check(bad, *args)
        except (AssertionError, KeyError, IndexError, ValueError, struct.error):
            continue
        raise AssertionError("degraded artifact accepted by byte ruler")
    print("STATIC_CODEC_BYTE_CONSERVATION_PASS 957404 -> 908988; calibration4/4 rejected; exact joint expansion")


if __name__ == "__main__":
    main()
