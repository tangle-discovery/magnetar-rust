#!/usr/bin/env python3
"""Fresh native C3 acceptance/binding scenarios; does not certify soundness."""
import argparse
import hashlib
import json
import os
import pathlib
import struct
import subprocess


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    parser.add_argument("--seed", type=pathlib.Path, help="32-byte seed for an exact-input rerun; default is fresh")
    parser.add_argument("--legacy-baseline", type=pathlib.Path)
    args = parser.parse_args()
    root = pathlib.Path(__file__).resolve().parents[2]
    out = args.out.resolve(); out.mkdir(parents=True, exist_ok=True)
    commands = []
    report = {"status": "IN_PROGRESS", "source": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
              "source_hashes": {p: digest(root / p) for p in ["crates/mprove/src/c3.rs", "crates/mprove/src/pcs.rs"]},
              "binaries": {n: digest(root / "target/release" / n) for n in ["magnetar-prove", "magnetar-verify", "magnetar-preprocess"]},
              "commands": commands, "soundness_certified": False, "program_absent_jail": False}
    def save():
        (out / "receipt.json").write_text(json.dumps(report, indent=2) + "\n")
    def run(name, argv, accept):
        p = subprocess.run([str(x) for x in argv], cwd=out, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        (out / (name + ".stdout")).write_bytes(p.stdout)
        (out / (name + ".stderr")).write_bytes(p.stderr)
        okay = p.returncode == 0 if accept else p.returncode > 0 and b"panicked at" not in p.stderr
        commands.append({"name": name, "argv": [str(x) for x in argv], "returncode": p.returncode, "expected_accept": accept, "pass": okay})
        save()
        if not okay:
            raise ValueError("unexpected native outcome: " + name)
    bins = root / "target/release"
    program = root / "guests/fibonacci.elf"
    other = root / "guests/hot-cell-increment.elf"
    seed = args.seed.read_bytes() if args.seed else os.urandom(32)
    if len(seed) != 32: raise ValueError("seed must contain exactly 32 bytes")
    (out / "seed.bin").write_bytes(seed)
    run("preprocess", [bins / "magnetar-preprocess", "--program", program, "--vk", out / "vk.bin"], True)
    run("prove", [bins / "magnetar-prove", "--program", program, "--input", out / "seed.bin", "--cycles", "4096", "--proof", out / "proof.bin", "--public", out / "public.json"], True)
    public = json.loads((out / "public.json").read_text())
    a, b, c, _d = struct.unpack("<QQQQ", seed)
    for _ in range(16 + (a & 31)):
        b, c = c, (b + c) & ((1 << 64) - 1)
    if public["input"] != seed.hex() or public["output"] != struct.pack("<Q", b).hex():
        raise ValueError("independent fresh Fibonacci output mismatch")
    def verify(name, *, key="vk.bin", proof="proof.bin", instance="public.json", accept=False):
        run(name, [bins / "magnetar-verify", "--vk", out / key, "--cycles", "4096", "--proof", out / proof, "--public", out / instance], accept)
    verify("honest", accept=True)
    wire = (out / "proof.bin").read_bytes()
    pos = 16; sections = []
    while pos < len(wire):
        size = struct.unpack_from("<I", wire, pos)[0]; pos += 4
        if pos + size > len(wire): raise ValueError("proof section overflow")
        sections.append((pos, size)); pos += size
    if len(sections) != 10 or sections[-1][1] < 32: raise ValueError("proof layout")
    for name, offset in [("changed_commitment", sections[-1][0]), ("changed_vs_message", sections[0][0] + 12), ("changed_retired", 12)]:
        bad = bytearray(wire); bad[offset] ^= 1; (out / (name + ".bin")).write_bytes(bad)
        verify(name, proof=name + ".bin")
    for name, field in [("changed_output", "output"), ("changed_input", "input")]:
        bad = dict(public); value = bytearray.fromhex(bad[field]); value[0] ^= 1; bad[field] = value.hex()
        (out / (name + ".json")).write_text(json.dumps(bad))
        verify(name, instance=name + ".json")
    run("preprocess_other", [bins / "magnetar-preprocess", "--program", other, "--vk", out / "other-vk.bin"], True)
    verify("cross_key", key="other-vk.bin")
    (out / "truncated.bin").write_bytes(wire[:sections[-1][0] + 31])
    verify("truncated_commitment", proof="truncated.bin")
    if args.legacy_baseline:
        old = args.legacy_baseline.resolve()
        run("legacy_domain_rejected", [bins / "magnetar-verify", "--vk", old / "probes/vk.bin", "--cycles", "1048576", "--proof", old / "proof.bin", "--public", old / "public.json"], False)
    report.update(status="SCENARIOS_PASS", seed_sha256=digest(out / "seed.bin"), program_sha256=digest(program),
                  retired=struct.unpack_from("<I", wire, 12)[0], padded=1 << struct.unpack_from("<I", wire, 8)[0],
                  proof_bytes=len(wire), proof_sha256=digest(out / "proof.bin"), independent_fibonacci_output=public["output"])
    save()
    print("SCENARIOS_PASS", len(commands), "native commands; fresh reference output agrees")


if __name__ == "__main__":
    main()
