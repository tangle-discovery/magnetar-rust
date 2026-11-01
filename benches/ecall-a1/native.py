#!/usr/bin/env python3
"""Native ABI controls and byte conservation; no soundness assertion.

The director's independently calibrated proof_anatomy_e executable is required.
Pass its exact path; its hash is recorded separately from the measured binaries.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import time


def sha(path):
    path = Path(path)
    return {"path": str(path.resolve()), "bytes": path.stat().st_size,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def elf(words):
    code = b"".join(struct.pack("<I", w) for w in words)
    hdr = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + b"\0" * 9,
                      2, 243, 1, 0x1000, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    ph = struct.pack("<IIQQQQQQ", 1, 5, 120, 0x1000, 0x1000, len(code), len(code), 4)
    return hdr + ph + code


def addi(rd, rs, imm):
    return ((imm & 4095) << 20) | (rs << 15) | (rd << 7) | 0x13


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source-root", required=True, type=Path)
    ap.add_argument("--bin-dir", required=True, type=Path)
    ap.add_argument("--anatomy", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    root, bins, anatomy, out = (p.resolve() for p in [a.source_root, a.bin_dir, a.anatomy, a.out])
    out.mkdir(parents=True, exist_ok=False)
    seed = out / "seed.bin"
    seed.write_bytes(bytes(range(32)))
    words = [addi(17, 0, 3), addi(10, 0, 0x5a)]
    expected = b""
    for length in range(1, 9):
        words += [addi(11, 0, length), 0x73]
        expected += (0x5a).to_bytes(8, "little")[:length]
    words += [addi(10, 0, 0), addi(17, 0, 93), 0x73]
    guest = out / "lengths1to8.elf"
    guest.write_bytes(elf(words))
    other = out / "different.elf"
    other.write_bytes(elf([addi(17, 0, 93), 0x73]))
    vk, proof, public = (out / p for p in ["vk.bin", "proof.bin", "public.json"])
    commands = []

    def run(name, argv, honest=True):
        cmd = list(map(str, argv))
        start = time.monotonic()
        p = subprocess.run(cmd, capture_output=True, cwd=out)
        (out / (name + ".stdout")).write_bytes(p.stdout)
        (out / (name + ".stderr")).write_bytes(p.stderr)
        commands.append({"name": name, "argv": cmd, "exit_code": p.returncode,
                         "wall_s": time.monotonic() - start})
        assert (p.returncode == 0) == honest, (name, p.returncode, p.stderr[-1500:])
        return p.stdout

    run("preprocess", [bins / "magnetar-preprocess", "--program", guest, "--vk", vk])
    run("prove", [bins / "magnetar-prove", "--program", guest, "--input", seed,
                  "--cycles", 4096, "--proof", proof, "--public", public])
    pub = json.loads(public.read_text())
    assert bytes.fromhex(pub["output"]) == expected

    def verify(name, pf=proof, instance=public, key=vk, cycles=4096, honest=False):
        run(name, [bins / "magnetar-verify", "--vk", key, "--cycles", cycles,
                   "--proof", pf, "--public", instance], honest)

    verify("honest", honest=True)  # cwd contains no guest from the repository.
    b = bytearray(proof.read_bytes())
    b[len(b) // 2] ^= 1
    changed = out / "modified.bin"
    changed.write_bytes(b)
    verify("modified-proof", pf=changed)
    wrong = dict(pub)
    wrong["output"] = (bytes([expected[0] ^ 1]) + expected[1:]).hex()
    wrong_public = out / "wrong-output.json"
    wrong_public.write_text(json.dumps(wrong))
    verify("modified-output", instance=wrong_public)
    vk2 = out / "other-vk.bin"
    run("preprocess-other", [bins / "magnetar-preprocess", "--program", other, "--vk", vk2])
    verify("modified-key", key=vk2)
    verify("modified-request", cycles=4097)
    inventory = run("anatomy", [anatomy, vk, proof, public, 4096])
    anatomy_json = json.loads(inventory)
    (out / "anatomy.json").write_text(json.dumps(anatomy_json, indent=2) + "\n")
    source = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    receipt = {"kind": "evidence", "scope": "native CLI controls; third-read activation status stated separately",
               "source": source, "source_dirty": subprocess.check_output(["git", "status", "--porcelain"], cwd=root, text=True),
               "commands": commands, "anatomy": anatomy_json,
               "files": {p.name: sha(p) for p in [guest, other, seed, proof, vk, public, anatomy, Path(__file__)]},
               "binaries": {name: sha(bins / name) for name in ["magnetar-preprocess", "magnetar-prove", "magnetar-verify"]},
               "hardware": {"hostname": platform.node(), "uname": list(platform.uname()),
                            "cpuinfo_sha256": hashlib.sha256(Path("/proc/cpuinfo").read_bytes()).hexdigest(),
                            "cpu_model": next(x.split(":", 1)[1].strip() for x in Path("/proc/cpuinfo").read_text().splitlines() if x.startswith("model name")),
                            "affinity": sorted(os.sched_getaffinity(0)),
                            "cpu_max": Path("/sys/fs/cgroup/cpu.max").read_text().strip(),
                            "memory_max": Path("/sys/fs/cgroup/memory.max").read_text().strip()},
               "conditional_bits_per_level": 123.68117478509545, "full_established_bits": 0}
    (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print("NATIVE_HONEST_ACCEPT_MODIFIED_PROOF_OUTPUT_KEY_REQUEST_REJECT")


if __name__ == "__main__":
    main()
