#!/usr/bin/env python3
"""Independent parent check of the committed Keccak guest partial.

Finite output/count diagnostics, not a universal equivalence or impossibility
proof. The unchanged strict4096 failures remain part of the receipt.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[3])
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--candidate-ref", default="a92dd3b057dff776e7c15cb941fb1a64e216fb3f")
    ap.add_argument("--candidate-count", type=int, default=4781)
    args = ap.parse_args()
    root, out = args.repo.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    candidate = args.candidate_ref
    incumbent = "fcb98c5541c7782a44e5a4944f538a75579559dd"
    model_path = root / "scripts/referee/models.py"
    spec = importlib.util.spec_from_file_location("frozen_models", model_path)
    model = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(model)
    vector = json.loads((root/"docs/sources/reference-vectors/fips.json").read_text())["keccak_f1600_zero"]["output_hex"]
    assert model.m_keccak(bytes(32)).hex() == vector
    seeds = [bytes(32), bytes([255])*32, bytes(range(32))]
    seeds += [hashlib.sha256(b"parent-verify-growth-d-check:" + bytes([i])).digest() for i in range(5)]
    runner = root / "target/release/rvrun"
    receipt = dict(incumbent_commit=incumbent, candidate_commit=candidate,
                   parent_source=subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip(),
                   runner_sha256=hashlib.sha256(runner.read_bytes()).hexdigest(),
                   model_sha256=hashlib.sha256(model_path.read_bytes()).hexdigest(),
                   scope="Parent native existing-ELF finite count/output checks; zero FIPS vector and frozen commission model. No independentISA, universal equivalence, impossibility, proof-byte, or timing conclusion.",
                   rows=[])
    for arm, ref, wanted_count in [("incumbent", incumbent, 5135), ("candidate", candidate, args.candidate_count)]:
        elf = out / (arm + ".elf")
        elf.write_bytes(subprocess.check_output(["git","-C",str(root),"show",ref+":guests/keccak-f1600.elf"]))
        for seed in seeds:
            expected = model.m_keccak(seed).hex()
            for cap in [8192,4096]:
                argv = [str(runner),str(elf),seed.hex(),"--cycles",str(cap)]
                p = subprocess.run(argv,capture_output=True,text=True)
                count = re.search(r"^cycles: ([0-9]+)$",p.stderr,re.M)
                row = dict(arm=arm,seed_hex=seed.hex(),elf_sha256=hashlib.sha256(elf.read_bytes()).hexdigest(),
                           argv=argv,exit=p.returncode,stdout=p.stdout,stderr=p.stderr,
                           retired=int(count[1]) if count else None,expected_output=expected)
                receipt["rows"].append(row)
                (out/"receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
                if cap == 8192:
                    assert p.returncode == 0 and row["retired"] == wanted_count and p.stdout.strip() == expected
                else:
                    assert p.returncode != 0 and "did not halt within" in p.stderr
        elf.unlink()
    print(f"PARENT_KECCAK_CHECK_PASS seeds=8 arms=2 incumbent5135 candidate{args.candidate_count} strict4096rejects both")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
