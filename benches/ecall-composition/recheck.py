#!/usr/bin/env python3
"""Recheck stored bytes/coverage, including degraded controls, without binaries.

This is an evidence audit. Cryptographic verification is the Cargo/CLI rerun.
"""
import argparse
import base64
import copy
import csv
import hashlib
import io
import json
from pathlib import Path
import tarfile
import zlib

if not __debug__:
    raise RuntimeError("evidence checks require assertions; run without python -O")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def table(data):
    return list(csv.DictReader(io.StringIO(data.decode()), delimiter="\t"))

def check(files, virtual=False):
    manifest = json.loads(files["manifest.json"])
    required = {"VS.bin", "MEM4.bin", "A1.bin", "Tape.bin", "Scan.bin", "Mosaic.bin",
                "key.bin", "input.bin", "output.bin", "coverage.tsv", "mosaic-spans.tsv", "codewords.tsv"}
    if virtual:
        required.remove("MEM4.bin")
        required.update({"VMEM.bin","Shift.bin","requests.tsv","layout.tsv"})
    assert set(manifest["files"]) == required
    for name, stat in manifest["files"].items():
        assert len(files[name]) == stat["bytes"] and sha(files[name]) == stat["sha256"]
    groups = {}
    for row in table(files["coverage.tsv"]):
        assert row["value_F256_LE"] == row["source_F256_LE"]
        assert len(row["point_F256_LE"]) == 64 * int(row["variables"])
        group = "residuals" if virtual else row["group"].split(":")[0]
        groups[group] = groups.get(group, 0)+1
    assert groups == ({"residuals":230} if virtual else {"VS":28, "MEM4":65, "A1":19, "Tape":73, "Scan":18})
    if virtual:
        qs=table(files["requests.tsv"])
        assert len(qs)==4 and [q["origin"] for q in qs]==["VS","VS","VS","RouterShift"]
        assert {r["segment"] for r in table(files["layout.tsv"]) if r["retained_index"]=="UNCOMMITTED"}=={"Rs1v","Rs2v","Rdv"}
    pos = 0
    for span in table(files["mosaic-spans.tsv"]):
        assert int(span["offset"]) == pos
        size = int(span["bytes"])
        assert sha(files["Mosaic.bin"][pos:pos+size]) == span["sha256"]
        pos += size
    assert pos == len(files["Mosaic.bin"])
    assert {x["name"] for x in table(files["codewords.tsv"])} == {"G","ROM","RAM0","terminal"}
    native = manifest["native"]
    anatomy = native["anatomy"]
    assert anatomy["framing_bytes"] + sum(s["bytes"] for s in anatomy["sections"]) == anatomy["proof_bytes"] == 437232
    assert anatomy["key_bytes"] == 155 and anatomy["public_bytes"] == 243
    assert sum(s["bytes"] for s in anatomy["mosaic_spans"]) == next(s["bytes"] for s in anatomy["sections"] if s["name"] == "Mosaic")
    calls = {c["name"]:c["exit_code"] for c in native["commands"]}
    assert calls["honest"] == 0
    assert all(calls[name] != 0 for name in ["modified-proof","modified-output","modified-key","modified-request"])
    assert manifest["established_system_bits"] == 0
    return manifest

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bundle", type=Path)
    ap.add_argument("--pages-root", type=Path, default=Path("."))
    ap.add_argument("--virtual", action="store_true")
    ap.add_argument("--part-prefix", default="bundle.part")
    ap.add_argument("--parts", type=int, default=40)
    ap.add_argument("--expected-sha", default="9dd5ab0970ec3d9283d0a4c6386512f4351c6bde09aa33a4a83f5209742db431")
    ap.add_argument("--expected-bytes", type=int, default=243383)
    a = ap.parse_args()
    if a.bundle:
        packed = a.bundle.read_bytes()
    else:
        prefix = a.pages_root / "pages/magnetar-rust-sandbox/artifacts/proof-size/e-tape-composition"
        packed = b"".join(base64.b64decode((prefix / f"{a.part_prefix}{i:03}.b64.md").read_text().split("```text\n",1)[1].split("\n```",1)[0], validate=True) for i in range(a.parts))
    assert len(packed) == a.expected_bytes and sha(packed) == a.expected_sha
    with tarfile.open(fileobj=io.BytesIO(zlib.decompress(packed))) as tar:
        files = {m.name:tar.extractfile(m).read() for m in tar.getmembers()}
    check(files,a.virtual)
    for mode in range(6):
        bad = copy.deepcopy(files)
        if mode == 0: del bad["A1.bin"]
        elif mode == 1: bad["Mosaic.bin"] = bad["Mosaic.bin"][:-1]
        elif mode == 2:
            if a.virtual:
                rows=bad["coverage.tsv"].decode().splitlines();fields=rows[1].split("\t");fields[-1]=("1" if fields[-1][0]=="0" else "0")+fields[-1][1:];rows[1]="\t".join(fields);bad["coverage.tsv"]=("\n".join(rows)+"\n").encode()
            else: bad["coverage.tsv"] = bad["coverage.tsv"].replace(b"MEM4",b"LOST",1)
        elif mode == 3: bad["mosaic-spans.tsv"] = b"\n".join(bad["mosaic-spans.tsv"].split(b"\n")[:-3])+b"\n"
        elif mode == 4: bad["codewords.tsv"] = bad["codewords.tsv"].replace(b"terminal",b"missing")
        else:
            m = json.loads(bad["manifest.json"]);m["native"]["anatomy"]["framing_bytes"] = 0
            bad["manifest.json"] = json.dumps(m).encode()
        if mode in [2,3,4]:
            m = json.loads(bad["manifest.json"])
            for name in ["coverage.tsv","mosaic-spans.tsv","codewords.tsv"]:
                m["files"][name] = {"bytes":len(bad[name]),"sha256":sha(bad[name])}
            bad["manifest.json"] = json.dumps(m).encode()
        try: check(bad,a.virtual)
        except (AssertionError, KeyError, ValueError): pass
        else: raise AssertionError(f"degraded evidence accepted: {mode}")
    print("RECORDED_COMPOSITION_BYTE_COVERAGE_PASS source_evaluations="+str(230 if a.virtual else 203)+" degraded_rejections=6 established_bits=0")

if __name__ == "__main__":
    main()
