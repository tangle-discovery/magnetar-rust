#!/usr/bin/env python3
"""Check an existing native Merkle proof; preserve every control's command/exit.

Large-budget acceptance is explicitly separate from the fixed4096 contract.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dir", type=Path, required=True)
    p.add_argument("--cycles", type=int, required=True)
    args = p.parse_args()
    folder = args.dir.resolve()
    public = json.loads((folder / "public.json").read_text())
    seed = (folder / "input.bin").read_bytes()
    if public["input"] != seed.hex():
        raise ValueError("public input differs from seed")
    h = hashlib.sha256(seed).digest()
    for i in range(2):
        s = hashlib.sha256(seed + bytes([i])).digest()
        h = hashlib.sha256(s+h if seed[0] >> i & 1 else h+s).digest()
    if public["output"] != h.hex():
        raise ValueError("public output differs from independent hashlib construction")
    rows = []
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        tmp = Path(tmp)
        # Only vk/proof/public are copied to this working directory.
        for name in ["vk.bin", "proof.bin", "public.json"]:
            (tmp / name).write_bytes((folder / name).read_bytes())

        def verify(label, *, vk="vk.bin", proof="proof.bin", public="public.json", cycles=None, accepts=False):
            cmd = [str(ROOT / "target/release/magnetar-verify"), "--vk", vk,
                   "--proof", proof, "--public", public, "--cycles", str(args.cycles if cycles is None else cycles)]
            start = time.monotonic()
            r = subprocess.run(cmd, cwd=tmp, text=True, capture_output=True, timeout=120)
            rows.append(dict(label=label, command=cmd, returncode=r.returncode,
                             stdout=r.stdout, stderr=r.stderr, elapsed_s=time.monotonic()-start,
                             expected_accept=accepts, pass_=(r.returncode == 0) == accepts))
        verify("honest-program-absent-cwd", accepts=True)
        original = (tmp / "proof.bin").read_bytes()
        for pos in [0, len(original)//2, len(original)-1]:
            bad = bytearray(original); bad[pos] ^= 1
            (tmp / "bad-proof.bin").write_bytes(bad)
            verify(f"proof-byte-{pos}", proof="bad-proof.bin")
        data = json.loads((tmp / "public.json").read_text())
        for field in ["output", "input", "program"]:
            bad = data.copy()
            b = bytearray.fromhex(bad[field]); b[0] ^= 1; bad[field] = b.hex()
            (tmp / "bad-public.json").write_text(json.dumps(bad))
            verify("wrong-"+field, public="bad-public.json")
        subprocess.run([str(ROOT / "target/release/magnetar-preprocess"), "--program",
                        str(ROOT / "guests/sha256.elf"), "--vk", str(tmp / "other-vk.bin")], check=True)
        verify("cross-key", vk="other-vk.bin")
        verify("wrong-request-minus-one", cycles=args.cycles-1)
        verify("wrong-request-plus-one", cycles=args.cycles+1)
        verify("wrong-request-strict4096", cycles=4096)
    report = dict(cycles=args.cycles, proof_bytes=len(original), vk_bytes=(folder / "vk.bin").stat().st_size,
                  proof_sha256=hashlib.sha256(original).hexdigest(), rows=rows,
                  scope="Native proof controls at explicitly requested cycles; no strict4096 fit claim")
    (folder / "controls.json").write_text(json.dumps(report, indent=2)+"\n")
    if not all(r["pass_"] for r in rows):
        raise RuntimeError(json.dumps(rows))
    print(f"NATIVE_MERKLE_CONTROLS_PASS rows={len(rows)} cycles={args.cycles} proof_bytes={len(original)}")


if __name__ == "__main__":
    main()
