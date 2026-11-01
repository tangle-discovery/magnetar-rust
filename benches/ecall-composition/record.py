#!/usr/bin/env python3
"""Preserve exact component bytes and existing native controls; no security verdict."""
import argparse
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import subprocess
import tarfile
import zlib

if not __debug__:
    raise RuntimeError("evidence checks require assertions; run without python -O")

ROOT = Path(__file__).resolve().parents[2]

def digest(data):
    return hashlib.sha256(data).hexdigest()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--components", type=Path, required=True)
    ap.add_argument("--native", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--virtual", action="store_true")
    a = ap.parse_args()
    native = json.loads((a.native / "receipt.json").read_text())
    anatomy = native["anatomy"]
    assert anatomy["framing_bytes"] + sum(x["bytes"] for x in anatomy["sections"]) == anatomy["proof_bytes"]
    for name, field in [("proof.bin", "proof"), ("vk.bin", "key"), ("public.json", "public")]:
        data = (a.native / name).read_bytes()
        assert len(data) == anatomy[field+"_bytes"] and digest(data) == anatomy[field+"_sha256"]
    calls = {c["name"]: c for c in native["commands"]}
    assert calls["honest"]["exit_code"] == 0
    for name in ["modified-proof", "modified-output", "modified-key", "modified-request",
                 "invalid-length-zero", "invalid-length-nine", "invalid-length-bit8", "invalid-length-bit63"]:
        assert calls[name]["exit_code"] != 0, name
    components = {p.name: p.read_bytes() for p in a.components.iterdir() if p.is_file()}
    covered = list(csv.DictReader(io.StringIO(components["coverage.tsv"].decode()), delimiter="\t"))
    groups = {}
    for row in covered:
        assert row["value_F256_LE"] == row["source_F256_LE"]
        assert len(row["point_F256_LE"]) == 64 * int(row["variables"])
        group = "residuals" if a.virtual else row["group"].split(":")[0]
        groups[group] = groups.get(group, 0) + 1
    assert groups == ({"residuals":230} if a.virtual else {"MEM4": 65, "A1": 19, "Tape": 73, "Scan": 18, "VS": 28})
    if a.virtual:
        requests=list(csv.DictReader(io.StringIO(components["requests.tsv"].decode()),delimiter="\t"))
        assert len(requests)==4 and [r["origin"] for r in requests]==["VS","VS","VS","RouterShift"]
        layout=list(csv.DictReader(io.StringIO(components["layout.tsv"].decode()),delimiter="\t"))
        assert {r["segment"] for r in layout if r["retained_index"]=="UNCOMMITTED"}=={"Rs1v","Rs2v","Rdv"}
    spans = list(csv.DictReader(io.StringIO(components["mosaic-spans.tsv"].decode()), delimiter="\t"))
    pos = 0
    for span in spans:
        assert int(span["offset"]) == pos
        size = int(span["bytes"])
        assert digest(components["Mosaic.bin"][pos:pos+size]) == span["sha256"]
        pos += size
    assert pos == len(components["Mosaic.bin"])
    files = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard",
        "crates", "benches/ecall-composition", "Cargo.toml", "Cargo.lock", ".cargo/config.toml"], cwd=ROOT, text=True).splitlines()
    sources = {p: digest((ROOT / p).read_bytes()) for p in sorted(set(files)) if (ROOT / p).is_file()}
    owners = {}
    mr="6eb2d5b" if a.virtual else "50831d9"
    sources_to_read=[("address_bind",mr),("ram_init",mr),("memory_construction",mr),("memwire256",mr),("ecall_a1","95603f8")]
    if a.virtual: sources_to_read += [(name,mr) for name in ["virtual_batch","virtual_consumer","virtual_memory"]]
    for name, rev in sources_to_read:
        data = subprocess.check_output(["git", "show", f"{rev}:crates/mprove/src/{name}.rs"], cwd=ROOT)
        owners[name] = {"commit": subprocess.check_output(["git", "rev-parse", rev], cwd=ROOT, text=True).strip(), "sha256": digest(data)}
    manifest = {"kind": "evidence", "scope": "staged VS/RouterShift/VMEM/A1/Tape/Scan with uncommitted registers; other current sources retained" if a.virtual else "isolated VS/MEM4/A1/Tape/Scan source composition; production activation pending",
        "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "source_files": sources, "owner_sources": owners, "claims": groups,
        "files": {name: {"bytes": len(data), "sha256": digest(data)} for name, data in components.items()},
        "native": native, "host": {"hostname": platform.node(), "cpuinfo_sha256": digest(Path("/proc/cpuinfo").read_bytes()),
            "affinity": sorted(os.sched_getaffinity(0)), "cpu_max": Path("/sys/fs/cgroup/cpu.max").read_text().strip(),
            "memory_max": Path("/sys/fs/cgroup/memory.max").read_text().strip()},
        "rustc": subprocess.check_output(["rustc", "-Vv"], text=True),
        "conditional_bits_per_level": 123.68117478509545, "established_system_bits": 0}
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "manifest.json").write_text(json.dumps(manifest, indent=2)+"\n")
    components["manifest.json"] = (a.out / "manifest.json").read_bytes()
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        for name, data in sorted(components.items()):
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    packed = zlib.compress(archive.getvalue(), 9)
    (a.out / "bundle.tar.zlib").write_bytes(packed)
    print("ECALL_COMPOSITION_RECORD_PASS", len(covered), "source evaluations; native", anatomy["proof_bytes"], "bytes; bundle", len(packed), digest(packed))

if __name__ == "__main__":
    main()
