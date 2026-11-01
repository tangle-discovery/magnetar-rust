#!/usr/bin/env python3
"""Independently replay the new Keccak proof on the frozen terminal-v4 source."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

REF = "3a3b3964a1dd11ea4768c8c19d46780cde270091"
BASE = "artifacts/verify-growth-d/keccak/joint-s9/matched-sparse-proof/"
VFY_REF = "1dc3be4180a789766c34284ded2738703703e6f7"
VFY_PATH = "artifacts/verify-growth-d/ladder/current-b8e9cef/frozen-bin/magnetar-verify"
VFY_SHA = "46e772952048b16c9f1579a0825da2bb9d3a703afc6c6860f9ef495e11a4cd1b"
TREE = "4d9305f3add6a6067c7bc882bf409329feeb8e73"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    root = Path(__file__).resolve().parents[3]
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)

    def blob(ref, path):
        return subprocess.check_output(["git", "-C", str(root), "show", ref + ":" + path])

    raw = blob(REF, BASE + "receipt.json")
    child = json.loads(raw)
    tree = subprocess.check_output(["git", "-C", str(root), "rev-parse", child["source_commit"] + ":crates"], text=True).strip()
    assert tree == TREE
    assert child["elf_sha256"] == "1a73f739dc4c2cad783f07a8752c6f4225bbee0166a8b8c28d0f47302dc20849"
    assert child["requested_cycles"] == 8192 and not child["strict4096fit"]
    report = dict(child_commit=REF, proof_source=child["source_commit"], production_crates_tree=tree,
                  parent_verifier_sha256=VFY_SHA, child_binary_sha256=child["binary_sha256"],
                  protocol="terminal-v4", seed_hex=child["seed"],
                  scope="Parent fresh 1 honest/5 rejection calls with a separately frozen verifier of the same crates tree, in a program-free cwd. No parent timing, kernel read-denial, independent ISA, all-seed equivalence or full-system security claim. Before-proof byte count remains a matched child-reported datum.",
                  hashes={}, calls=[])
    for name in ["proof.bin", "vk.bin", "public.json", "other.vk"]:
        data = blob(REF, BASE + name)
        (out / name).write_bytes(data)
        report["hashes"][name] = hashlib.sha256(data).hexdigest()
    assert (out / "proof.bin").stat().st_size == 935480 == child["file_bytes"]["proof.bin"]
    assert (out / "vk.bin").stat().st_size == child["file_bytes"]["vk.bin"] == 155
    public = json.loads((out / "public.json").read_text())
    assert public["program"] == child["elf_sha256"] and public["input"] == child["seed"]
    verifier = out / "verifier"
    verifier.write_bytes(blob(VFY_REF, VFY_PATH))
    assert hashlib.sha256(verifier.read_bytes()).hexdigest() == VFY_SHA
    verifier.chmod(0o700)
    proof = bytearray((out / "proof.bin").read_bytes()); proof[len(proof) // 2] ^= 1
    (out / "changed.bin").write_bytes(proof)
    for field in ["input", "output"]:
        bad = dict(public)
        data = bytearray.fromhex(bad[field]); data[0] ^= 1
        bad[field] = data.hex()
        (out / (field + ".json")).write_text(json.dumps(bad))
    common = ["--vk", str(out / "vk.bin"), "--cycles", "8192", "--proof", str(out / "proof.bin"), "--public", str(out / "public.json")]
    variants = [("honest", common, 0)]
    for label, index, value in [("modified-proof", 5, str(out / "changed.bin")),
                                 ("modified-input", 7, str(out / "input.json")),
                                 ("modified-output", 7, str(out / "output.json")),
                                 ("different-key", 1, str(out / "other.vk")),
                                 ("different-request-same-trace-bucket", 3, "8191")]:
        argv = list(common); argv[index] = value
        variants.append((label, argv, 1))
    for label, argv, wanted in variants:
        p = subprocess.run([str(verifier)] + argv, cwd=out, capture_output=True, text=True)
        report["calls"].append(dict(label=label, argv=[str(verifier)] + argv, exit=p.returncode, stdout=p.stdout, stderr=p.stderr))
        (out / "receipt.json").write_text(json.dumps(report, indent=2) + "\n")
        assert p.returncode == wanted
        assert ("ms ACCEPT" if wanted == 0 else "magnetar-verify: REJECT") in p.stderr
    for path in out.iterdir():
        if path.name != "receipt.json":
            path.unlink()
    print("PARENT_KECCAK_4712_PROOF_CHECK_PASS honest=1 rejection=5 proofBytes935480 VK155 terminalV4")


if __name__ == "__main__":
    main()
