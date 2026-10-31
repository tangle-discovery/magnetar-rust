#!/usr/bin/env python3
"""Compare delivered hash guests with NIST SHA-256 and XKCP Keccak vectors.

This tests hash output, using a large execution budget. It does not settle the
separate halt-within-4096 contract, proof soundness, or independent ISA claims.
"""
import argparse, hashlib, json, pathlib, re, subprocess, sys

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[1])
    ap.add_argument("--out", type=pathlib.Path)
    args = ap.parse_args()
    root = args.repo.resolve()
    vectors = json.loads((root / "docs/sources/reference-vectors/fips.json").read_text())
    rows = []
    def run(name, seed, expected, source):
        elf = root / "guests" / (name + ".elf")
        cmd = [str(root / "target/release/rvrun"), str(elf), seed.hex(), "--cycles", "1048576"]
        p = subprocess.run(cmd, text=True, capture_output=True, timeout=120)
        got = p.stdout.strip()
        rows.append(dict(guest=name, elf_sha256=hashlib.sha256(elf.read_bytes()).hexdigest(),
                         seed_hex=seed.hex(), command=cmd, source=source, expected=expected,
                         observed=got, stderr=p.stderr.strip(), exit=p.returncode,
                         pass_=p.returncode == 0 and got == expected))
    v = vectors["sha256"]
    seed = bytes.fromhex(v["input_hex"])
    if hashlib.sha256(seed).hexdigest() != v["output_hex"]:
        raise RuntimeError("independent hashlib disagrees with NIST vector")
    run("sha256", seed, v["output_hex"], v["source"])
    v = vectors["keccak_f1600_zero"]
    run("keccak-f1600", bytes.fromhex(v["input_seed_hex"]), v["output_hex"], v["source"])
    for i in range(16):
        seed = hashlib.sha256(b"magnetar-20261031f-fips:" + bytes([i])).digest()
        run("sha256", seed, hashlib.sha256(seed).hexdigest(), "Python hashlib / OpenSSL SHA-256")
        a = int.from_bytes(seed[:8], "little")
        h = hashlib.sha256(seed).digest()
        for j in range(2):
            sibling = hashlib.sha256(seed + bytes([j])).digest()
            h = hashlib.sha256(sibling + h if (a >> j) & 1 else h + sibling).digest()
        run("sha256-merkle-path", seed, h.hex(), "Python hashlib / OpenSSL SHA-256")
    report = dict(source=subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip(),
                  runner_sha256=hashlib.sha256((root / "target/release/rvrun").read_bytes()).hexdigest(),
                  vectors_sha256=hashlib.sha256((root / "docs/sources/reference-vectors/fips.json").read_bytes()).hexdigest(),
                  scope="guest hash outputs only, budget1048576; no proof/ISA/cycle-contract conclusion",
                  rows=rows)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n")
    failed = sum(not r["pass_"] for r in rows)
    print(("FIPS_GUESTS_PASS" if not failed else "FIPS_GUESTS_FAIL") + f" cases={len(rows)} failed={failed}")
    return bool(failed)
if __name__ == "__main__":
    sys.exit(main())

