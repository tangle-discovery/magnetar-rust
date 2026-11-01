#!/usr/bin/env python3
"""Independently check the pinned Merkle ELF partial on finite inputs.

This measures native guest outputs/counts. It establishes neither a universal
equivalence proof nor a lower bound for the unchanged 4096-instruction ceiling.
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
    args = ap.parse_args()
    root, out = args.repo.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    incumbent = "fcb98c5541c7782a44e5a4944f538a75579559dd"
    candidate = "eb52b798fe81f10055bcfb4be6bcf75108519758"
    model_path = root / "scripts/referee/models.py"
    spec = importlib.util.spec_from_file_location("frozen_models", model_path)
    model = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(model)
    seeds = [bytes(32), bytes([255]) * 32, bytes(range(32))]
    seeds += [hashlib.sha256(b"parent-merkle-d-check:" + bytes([i])).digest() for i in range(5)]
    runner = root / "target/release/rvrun"
    receipt = dict(
        incumbent_commit=incumbent, candidate_commit=candidate,
        parent_source=subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip(),
        runner_sha256=hashlib.sha256(runner.read_bytes()).hexdigest(),
        model_sha256=hashlib.sha256(model_path.read_bytes()).hexdigest(),
        scope="Parent native existing-ELF finite output/count check against frozen commission model. No independent ISA, universal equivalence, impossibility, proof-byte, timing, or baseline source-to-ELF correspondence conclusion.",
        rows=[])
    arms = [
        ("incumbent", incumbent, "guests/sha256-merkle-path.elf", range(32651, 32654), "1dc05be5d1e49d0352b5caefe2852840eeaf08572f3030c935eb460b3b74baf5"),
        ("candidate-v9", candidate, "artifacts/verify-growth-d/merkle/v9.elf", range(19042, 19045), "cd99123045b4c407466ed335a09560e7b375751c02096b69a4a6e2654e9eea56"),
    ]
    for arm, ref, path, wanted_counts, wanted_sha in arms:
        elf = out / (arm + ".elf")
        elf.write_bytes(subprocess.check_output(["git", "-C", str(root), "show", ref + ":" + path]))
        elf_sha = hashlib.sha256(elf.read_bytes()).hexdigest()
        assert elf_sha == wanted_sha
        for seed in seeds:
            expected = model.m_merklepath(seed).hex()
            for cap in [32768, 4096]:
                argv = [str(runner), str(elf), seed.hex(), "--cycles", str(cap)]
                p = subprocess.run(argv, capture_output=True, text=True)
                count = re.search(r"^cycles: ([0-9]+)$", p.stderr, re.M)
                row = dict(arm=arm, seed_hex=seed.hex(), elf_sha256=elf_sha,
                           argv=argv, exit=p.returncode, stdout=p.stdout, stderr=p.stderr,
                           retired=int(count[1]) if count else None, expected_output=expected)
                receipt["rows"].append(row)
                (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
                if cap == 32768:
                    assert p.returncode == 0 and row["retired"] in wanted_counts and p.stdout.strip() == expected
                else:
                    assert p.returncode != 0 and "did not halt within" in p.stderr
        elf.unlink()
    print("PARENT_MERKLE_CHECK_PASS seeds=8 arms=2 incumbent32651-32653 candidate19042-19044 strict4096rejects both")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
