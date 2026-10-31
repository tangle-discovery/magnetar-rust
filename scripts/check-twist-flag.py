#!/usr/bin/env python3
"""Native verifier scenario for canonical Twist optional-field flags."""
import argparse
import importlib.util
import json
import subprocess
from pathlib import Path

spec = importlib.util.spec_from_file_location("anatomy", Path(__file__).with_name("proof-anatomy.py"))
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--proof", required=True, type=Path)
    p.add_argument("--vk", required=True, type=Path)
    p.add_argument("--public", required=True, type=Path)
    p.add_argument("--verifier", required=True, type=Path)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--cycles", type=int, default=4096)
    p.add_argument("--expect", choices=("accept", "reject"), required=True)
    args = p.parse_args()
    wire = args.proof.read_bytes()
    report = a.analyze(wire, args.vk.read_bytes())
    args.out.mkdir(parents=True, exist_ok=True)
    observations = []
    for section in ("registers", "ram", "scan"):
        flag = report["twist_codecs"][section]["fresh_flag"]
        if flag["value"] != 0:
            continue
        offset = report["sections"][section]["offset"] + flag["offset"]
        changed = bytearray(wire)
        changed[offset] = 2
        assert changed[offset:offset + 4] == b"\x02\x00\x00\x00"
        path = args.out / (section + "-flag2.bin")
        path.write_bytes(changed)
        cmd = [str(args.verifier.resolve()), "--vk", str(args.vk.resolve()),
               "--proof", str(path.resolve()), "--public", str(args.public.resolve()),
               "--cycles", str(args.cycles)]
        done = subprocess.run(cmd, capture_output=True, text=True, check=False)
        observations.append({"section": section, "offset": offset, "before": 0, "after": 2,
                             "returncode": done.returncode, "stdout": done.stdout, "stderr": done.stderr,
                             "changed_proof": a.file_receipt(path), "argv": cmd})
    if not observations:
        raise ValueError("fixture has no absent optional fresh binding")
    (args.out / "receipt.json").write_text(json.dumps(observations, indent=2) + "\n")
    accepted = sum(o["returncode"] == 0 for o in observations)
    print(f"TWIST_FLAG_CONTROLS accepted={accepted}/{len(observations)} expected={args.expect}")
    if (args.expect == "accept" and accepted != len(observations)) or (args.expect == "reject" and accepted):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
