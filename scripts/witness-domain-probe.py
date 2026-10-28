#!/usr/bin/env python3
"""Construct legal ABI cases for the source-audited RAM coverage alerts.

Runs only the existing independent Python RV64I reference. Native Magnetar
preprocess/prove/verify remain separate required observations. No native
acceptance or rejection is inferred from a source-code guard.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    repo = a.repo.resolve()
    sys.path.insert(0, str(repo / "scripts/referee"))
    from rvasm import asm, write_elf
    from rvref import VM

    a.out.mkdir(parents=True, exist_ok=True)
    seed = bytes(32)
    (a.out / "seed.bin").write_bytes(seed)

    def emit():
        return [asm("addi", "a1", "zero", 8), asm("addi", "a7", "zero", 3), asm("ecall")]

    exit0 = [asm("addi", "a0", "zero", 0), asm("addi", "a7", "zero", 93), asm("ecall")]
    cases = [
        ("initial-cell-zero", [asm("ld", "a0", 0, "zero")] + emit() + exit0,
         [(0, struct.pack("<Q", 42))], struct.pack("<Q", 42),
         "nonzero initial data at address 0..8"),
        ("store-cell-zero", [asm("addi", "t0", "zero", 42), asm("sd", "t0", 0, "zero"),
                             asm("ld", "a0", 0, "zero")] + emit() + exit0,
         [], struct.pack("<Q", 42), "memory model's default port on non-memory rows"),
        ("one-gib-alias", [asm("lui", "t0", 4), asm("ld", "a0", 0, "t0")] + emit() +
         [asm("lui", "t0", 0x40004), asm("ld", "a0", 0, "t0")] + emit() + exit0,
         [(0x4000, struct.pack("<Q", 1)), (0x40004000, struct.pack("<Q", 2))],
         struct.pack("<QQ", 1, 2), "addresses differing by a multiple"),
    ]
    source = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"]).decode().strip()
    guard_source = subprocess.check_output(["git", "-C", str(repo), "show", f"{source}:crates/mprove/src/c3.rs"])
    results = []
    for name, words, data, expected, marker in cases:
        code = b"".join(struct.pack("<I", w) for w in words)
        segments = [(0x1000, 5, code, len(code))]
        segments += [(addr, 6, blob, len(blob)) for addr, blob in data]
        vm = VM(segments, 0x1000, max_cycles=4096)
        vm.input = seed
        while not vm.halted:
            vm.step()
        if bytes(vm.out) != expected:
            raise AssertionError(f"{name}: independent output mismatch")
        elf = a.out / f"{name}.elf"
        write_elf(str(elf), [{"vaddr": v, "flags": f, "data": b, "memsz": m}
                             for v, f, b, m in segments], 0x1000)
        if marker not in guard_source.decode():
            raise AssertionError(f"{name}: frozen source no longer has audited guard")
        blob = elf.read_bytes()
        results.append(dict(name=name, elf=elf.name, elf_hex=blob.hex(),
                            elf_sha256=hashlib.sha256(blob).hexdigest(),
                            reference_retired=vm.cycles, output_hex=vm.out.hex(),
                            native_prove="UNKNOWN", source_guard_marker=marker))
    print(json.dumps(dict(kind="evidence", source=source,
        c3_source_sha256=hashlib.sha256(guard_source).hexdigest(),
        seed_sha256=hashlib.sha256(seed).hexdigest(), seed_hex=seed.hex(),
        reference_scope="existing commission-derived Python VM; not Spike/QEMU",
        cases=results), indent=2))


if __name__ == "__main__":
    main()
