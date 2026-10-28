#!/usr/bin/env python3
"""Real CLI canonical-rejection gate; emits data and independently checks it.

Build the exact manifest first. Use --bin-dir and --binary-source to check a
preserved incumbent. A pass addresses these probes, not full VM soundness.
"""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import subprocess
import sys


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    p.add_argument("--bin-dir", type=Path, default=Path("target/release"))
    p.add_argument("--binary-source", required=True)
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    repo = a.repo.resolve()
    bins = (repo / a.bin_dir).resolve()
    out = a.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    spec = importlib.util.spec_from_file_location("twist_audit", repo / "scripts/twist-codec-audit.py")
    codec = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(codec)
    env = os.environ.copy()
    env["MAGNETAR_THREADS"] = "2"
    commands = []

    def run(name, binary, args):
        argv = [str(bins / binary), *map(str, args)]
        r = subprocess.run(argv, cwd=repo, env=env, capture_output=True, text=True)
        commands.append(dict(name=name, argv=argv, exit=r.returncode,
                             stdout=r.stdout, stderr=r.stderr))
        return r.returncode

    seed = bytes(range(32))
    (out / "input.bin").write_bytes(seed)
    for name, guest in [("key", "fibonacci"), ("other-key", "hot-cell-increment")]:
        if run(name, "magnetar-preprocess", ["--program", repo / f"guests/{guest}.elf",
                                            "--vk", out / f"{name}.bin"]):
            raise RuntimeError(name + " preprocess failed")
    if run("prove", "magnetar-prove", ["--program", repo / "guests/fibonacci.elf",
           "--input", out / "input.bin", "--cycles", 4096,
           "--proof", out / "proof.bin", "--public", out / "public.json"]):
        raise RuntimeError("honest prove failed")
    proof = (out / "proof.bin").read_bytes()
    accounting = codec.audit(proof)
    pub = json.loads((out / "public.json").read_text())
    words = [int.from_bytes(seed[i:i + 8], "little") for i in range(0, 32, 8)]
    x, y = words[1:3]
    for _ in range(16 + (words[0] & 31)):
        x, y = y, (x + y) % (1 << 64)
    if pub["output"] != x.to_bytes(8, "little").hex():
        raise RuntimeError("independent Fibonacci output disagrees")
    wrong = dict(pub)
    wrong["output"] = ("01" if pub["output"][:2] == "00" else "00") + pub["output"][2:]
    (out / "wrong-output.json").write_text(json.dumps(wrong) + "\n")
    cases = [("honest", out / "proof.bin", out / "public.json", out / "key.bin", 0)]

    def mutation(name, data):
        path = out / f"{name}.bin"
        path.write_bytes(data)
        cases.append((name, path, out / "public.json", out / "key.bin", 1))

    fresh = next(v for v in accounting["fresh_flags"] if v["path"] == "TwistRegs")
    for tag in (2, 256, 65536, 16777216):
        bad = bytearray(proof)
        bad[fresh["offset"]:fresh["offset"] + 4] = tag.to_bytes(4, "little")
        mutation(f"fresh-{tag}", bad)
    claims = next(c["records"] for c in accounting["claim_lists"]
                  if c["path"].startswith("TwistRegs.") and len(c["records"]) >= 2)
    i, j = [c["offset"] for c in claims[:2]]
    bad = bytearray(proof)
    bad[i:i + 36], bad[j:j + 36] = proof[j:j + 36], proof[i:i + 36]
    mutation("claim-permutation", bad)
    high = next(l["offset"] for l in accounting["leaves"] if l["path"] == "TwistRegs.q[0].hi")
    for name, offset in [("high-field", high), ("byte-flip", len(proof) // 2)]:
        bad = bytearray(proof)
        bad[offset] ^= 1
        mutation(name, bad)
    mutation("truncated", proof[:-1])
    mutation("trailing", proof + b"\x00")
    cases.extend([("wrong-output", out / "proof.bin", out / "wrong-output.json", out / "key.bin", 1),
                  ("cross-key", out / "proof.bin", out / "public.json", out / "other-key.bin", 1)])
    failed = []
    for name, path, public, key, expected in cases:
        code = run(name, "magnetar-verify", ["--vk", key, "--cycles", 4096,
                   "--proof", path, "--public", public])
        if code != expected:
            failed.append(name)
    for name, path, _, _, _ in cases[1:6]:
        try:
            codec.audit(path.read_bytes())
        except codec.DecodeError:
            continue
        failed.append("independent-parser-" + name)
    receipt = dict(binary_build_source=a.binary_source,
                   checkout=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip(),
                   host=platform.uname()._asdict(), affinity=sorted(os.sched_getaffinity(0)),
                   configured_threads=2, commands=commands, failed=failed,
                   files={str(f): dict(B=f.stat().st_size, sha256=digest(f)) for f in out.glob("*") if f.is_file()},
                   binaries={str(f): digest(f) for f in bins.glob("magnetar-*") if f.is_file() and not f.suffix},
                   elf_sha256=digest(repo / "guests/fibonacci.elf"),
                   cross_key_elf_sha256=digest(repo / "guests/hot-cell-increment.elf"),
                   padded_cycles=accounting["padded_cycles"], retired_cycles=accounting["retired_cycles"],
                   total_B=len(proof), proof_sha256=digest(out / "proof.bin"))
    (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    (out / "accounting.json").write_text(json.dumps(accounting, indent=2) + "\n")
    print(f"TWIST_CANONICAL_GATE {'FAIL' if failed else 'PASS'} checks={len(cases)} failed={failed} total_B={len(proof)}")
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
