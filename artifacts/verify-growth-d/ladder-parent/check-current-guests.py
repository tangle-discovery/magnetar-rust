#!/usr/bin/env python3
"""Check pinned repaired-source ladder guest counts and integer outputs.

Native diagnostics on existing ELFs, separate from child proof verification,
ISA validation, timing, and any full-system soundness conclusion.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    root = Path(__file__).resolve().parents[3]
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    ref = "5eaa270a1b21779fa5e9ccd3f946dc11c8a2c6cb"
    prefix = "artifacts/verify-growth-d/ladder/current-b8e9cef/"
    seed = bytes.fromhex("6a7d2e6a68361fd74917dd8db58f2c1e778acaf82dd971ff1bcb79f2323abf01")
    runner = root / "target/release/rvrun"

    def blob(path):
        return subprocess.check_output(["git", "-C", str(root), "show", ref + ":" + prefix + path])

    guests = json.loads(blob("guests.json"))
    receipt = dict(child_commit=ref, protocol_source="b8e9cefd5ce1e19292b0fddebd61926eec734092",
                   seed_hex=seed.hex(), runner_sha256=hashlib.sha256(runner.read_bytes()).hexdigest(),
                   scope="Parent finite native count/integer-output and committed byte checks, no new proof verification, independent ISA, timing, hardware comparison or security claim.", rows=[])
    for g in guests:
        k = g["k"]
        elf_bytes = blob(f"e{k}/guest.elf")
        elf = out / f"e{k}.elf"
        elf.write_bytes(elf_bytes)
        trace = json.loads(blob(f"e{k}/trace.json"))
        assert hashlib.sha256(elf_bytes).hexdigest() == g["elf_sha256"]
        assert trace["T"] == trace["requested_cycles"] == 1 << k
        assert trace["retired"] == trace["active_micro_rows"]
        assert trace["T"] - trace["retired"] == trace["halted_rows"] <= 8
        x = int.from_bytes(seed[8:16], "little")
        y = int.from_bytes(seed[16:24], "little")
        for _ in range(g["iters"]):
            x, y = y, (x + y) & ((1 << 64) - 1)
        expected = x.to_bytes(8, "little").hex()
        assert trace["output"] == expected
        row = dict(k=k, iterations=g["iters"], trace=trace, elf_sha256=g["elf_sha256"], calls=[])
        receipt["rows"].append(row)
        for cap in [1 << k, 1 << (k - 1)]:
            argv = [str(runner), str(elf), seed.hex(), "--cycles", str(cap)]
            p = subprocess.run(argv, capture_output=True, text=True)
            row["calls"].append(dict(argv=argv, exit=p.returncode, stdout=p.stdout, stderr=p.stderr))
            (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
            if cap == 1 << k:
                count = re.search(r"^cycles: (\d+)$", p.stderr, re.M)
                assert p.returncode == 0 and count and int(count[1]) == trace["retired"]
                assert p.stdout.strip() == expected
            else:
                assert p.returncode != 0 and "did not halt within" in p.stderr
        if k < 20:
            child = json.loads(blob(f"e{k}/receipt.json"))
            proof = blob(f"e{k}/proof.bin")
            vk = blob(f"e{k}/vk.bin")
            assert len(proof) == child["proof_bytes"] and len(vk) == child["vk_bytes"] <= 4096
            row.update(proof_bytes=len(proof), proof_sha256=hashlib.sha256(proof).hexdigest(), vk_bytes=len(vk))
        else:
            row["proof_receipts"] = "UNKNOWN in this pinned partial; e20 authorized separately by root"
        elf.unlink()
    (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print("PARENT_CURRENT_LADDER_GUEST_CHECK_PASS rungs=5 committedTrace4096-1048576 haltedMax5 halfBudgetRejects5 e20ProofUNKNOWN")


if __name__ == "__main__":
    main()
