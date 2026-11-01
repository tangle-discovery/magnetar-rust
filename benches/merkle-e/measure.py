#!/usr/bin/env python3
"""Measure an unchanged guest with the independent RV64I VM and hashlib.

Optional QEMU executes the same unmodified ELF using the existing audited
commission-ABI adapter. No expected answers are supplied to either VM.
Symbol attribution requires fixed instruction addresses and a normalizer replay.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
REF = ROOT / "artifacts/reference-rv64i"
sys.path[:0] = [str(REF / "corrected"), str(REF / "frozen"), str(REF)]
from rvref import VM
from qemu_abi import elf, engine_env, engine_path


def sha(data):
    return hashlib.sha256(data).hexdigest()


def symbols(path):
    b = path.read_bytes()
    off = struct.unpack_from("<Q", b, 40)[0]
    size, count = struct.unpack_from("<HH", b, 58)
    sections = [struct.unpack_from("<IIQQQQIIQQ", b, off+i*size) for i in range(count)]
    result = []
    for sec in sections:
        if sec[1] != 2:
            continue
        strings = sections[sec[6]]
        names = b[strings[4]:strings[4]+strings[5]]
        for pos in range(sec[4], sec[4]+sec[5], sec[9]):
            name, info, _, _, value, n = struct.unpack_from("<IBBHQQ", b, pos)
            if info & 15 == 2 and n:
                label = names[name:].split(b"\0", 1)[0].decode()
                result.append((value, value+n, label))
    return result


class ProfileVM(VM):
    def __init__(self, segs, entry, funcs):
        super().__init__(segs, entry, max_cycles=1 << 20)
        self.functions, self.ops, self.calls = Counter(), Counter(), Counter()
        self.memory_accesses, self.memory_by_function = Counter(), {}
        self.image_ranges = [(v, v+m) for v, _, _, m in segs]
        self.funcs = funcs
        self.last = None

    def step(self):
        pc = self.pc
        w = self.fetch(pc)
        fn = next((name for lo, hi, name in self.funcs if lo <= pc < hi), "unattributed")
        self.functions[fn] += 1
        if fn != self.last:
            self.calls[fn] += 1
        self.last = fn
        self.ops[f"{w & 127:02x}/{w >> 12 & 7:x}"] += 1
        op = w & 127
        if op in (0x03, 0x23):
            offset = w >> 20 if op == 0x03 else ((w >> 25) << 5) | ((w >> 7) & 31)
            if offset & 2048:
                offset -= 4096
            address = (self.x[(w >> 15) & 31] + offset) & ((1 << 64)-1)
            # This labels observed addresses; it does not infer stack objects.
            region = "stack_window" if 0xfffff000-(1 << 20) <= address < 0xfffff000 else (
                "loaded_image" if any(lo <= address < hi for lo, hi in self.image_ranges) else "other")
            key = ("load/" if op == 0x03 else "store/") + region
            self.memory_accesses[key] += 1
            self.memory_by_function.setdefault(fn, Counter())[key] += 1
        super().step()


def expected(seed, guest):
    h = hashlib.sha256(seed).digest()
    if guest == "sha256":
        return h
    for i in range(2):
        sibling = hashlib.sha256(seed + bytes([i])).digest()
        h = hashlib.sha256(sibling+h if seed[0] >> i & 1 else h+sibling).digest()
    return h


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--elf", type=Path, required=True)
    p.add_argument("--raw", type=Path)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--guest", choices=["sha256", "sha256-merkle-path"], default="sha256-merkle-path")
    p.add_argument("--seeds", type=Path, help="Reuse recorded seeds instead of drawing fresh inputs")
    p.add_argument("--qemu", action="store_true")
    p.add_argument("--source", type=Path, action="append", help="Explicit source files for a diagnostic variant")
    args = p.parse_args()
    image, entry, segs = elf(args.elf)
    funcs = []
    if args.raw:
        raw = args.raw.read_bytes()
        # The raw input retains ELF flags/sections, so parse its PT_LOADs here.
        ph = struct.unpack_from("<Q", raw, 32)[0]
        ps, pn = struct.unpack_from("<HH", raw, 54)
        texts = []
        for i in range(pn):
            typ, flags, off, v, _, n, _, _ = struct.unpack_from("<IIQQQQQQ", raw, ph+i*ps)
            if typ == 1 and flags & 1:
                texts.append((v, raw[off:off+n]))
        if [(v, len(b)) for v, b in texts] != [(v, len(b)) for v, f, b, _ in segs if f & 1]:
            raise ValueError("raw/normalized text address ranges differ")
        if not all(struct.unpack_from("<I", b, i)[0] & 3 == 3
                   for _, b in texts for i in range(0, len(b), 4)):
            raise ValueError("compressed raw text changes addresses")
        # AUIPC pairs become JAL/NOP or LUI/ADDI without moving symbols.
        with tempfile.TemporaryDirectory(dir=ROOT / "target") as td:
            normalized = Path(td) / "replay.elf"
            subprocess.run([str(ROOT / "target/release/normalize"), str(args.raw), str(normalized)], check=True)
            if normalized.read_bytes() != image:
                raise ValueError("normalizer replay mismatch")
        funcs = symbols(args.raw)
    args.out.mkdir(parents=True, exist_ok=True)
    seed_path = args.seeds or args.out / "seeds.json"
    if args.seeds is not None and not seed_path.is_file():
        raise FileNotFoundError(f"explicit seed corpus is not a regular file: {seed_path}")
    if seed_path.exists():
        seeds = json.loads(seed_path.read_text())
    else:
        seeds = {"zero": bytes(32).hex(), "ff": (bytes([255])*32).hex(),
                 "seq": bytes(range(32)).hex(), "alt": (bytes([0x55, 0xaa])*16).hex()}
        # All four branch orders with fresh hidden payloads.
        for i in range(4):
            s = bytearray(secrets.token_bytes(32)); s[0] = s[0] & 252 | i
            seeds[f"fresh-bits-{i}"] = s.hex()
        seed_path.write_text(json.dumps(seeds, indent=2)+"\n")
    if not isinstance(seeds, dict) or not seeds:
        raise ValueError("empty or malformed seed corpus")
    rows = []
    for name, value in seeds.items():
        seed = bytes.fromhex(value)
        if len(seed) != 32:
            raise ValueError(f"seed {name} must have exactly32 bytes")
        vm = ProfileVM(segs, entry, funcs)
        got = vm.run(seed)
        target = expected(seed, args.guest)
        cmd = [str(ROOT / "target/release/rvrun"), str(args.elf.resolve()), value, "--cycles", "1048576"]
        r = subprocess.run(cmd, text=True, capture_output=True, check=True)
        native_count = int(r.stderr.rsplit("cycles: ", 1)[1])
        if native_count != vm.cycles or not (r.stdout.strip() == got.hex() == target.hex()):
            raise RuntimeError(f"output/count mismatch for {name}: native={r.stdout.strip()} independent={got.hex()} expected={target.hex()}; retired={native_count}/{vm.cycles}")
        row = dict(name=name, seed_hex=value, input_sha256=sha(seed), output_hex=got.hex(),
                   expected_hex=target.hex(), retired=vm.cycles, requested=1048576,
                   strict4096=vm.cycles <= 4096, native_command=cmd,
                   native_stdout=r.stdout, native_stderr=r.stderr,
                   function_retired=dict(vm.functions), function_entry_segments=dict(vm.calls),
                   memory_accesses=dict(vm.memory_accesses),
                   memory_by_function={k: dict(v) for k, v in vm.memory_by_function.items()},
                   opcode_funct3=dict(vm.ops))
        if args.qemu:
            # The frozen adapter has essential RSP actions inside asserts.
            # Run that unchanged adapter in its own unoptimized interpreter,
            # even if this measurement runner was launched with python -O.
            env = os.environ.copy()
            env.pop("PYTHONOPTIMIZE", None)
            command = [sys.executable, str(REF / "qemu_abi.py"), str(args.elf.resolve()),
                       value, str((args.out / f"qemu-{name}.jsonl").resolve())]
            qemu = subprocess.run(command, env=env, cwd=ROOT, text=True,
                                  capture_output=True, timeout=120, check=True)
            data = json.loads(qemu.stdout)
            output, calls = bytes.fromhex(data["output_hex"]), data["ecalls"]
            if output != got:
                raise RuntimeError(f"QEMU output mismatch for {name}")
            row.update(qemu_output_hex=output.hex(), qemu_ecalls=calls,
                       qemu_adapter_command=command, qemu_adapter_optimized=False)
        rows.append(row)
    sources = [p.resolve() for p in args.source] if args.source else [ROOT / "guests/src/sha256-merkle-path/main.rs", ROOT / "guests/src/common/mod.rs"] + list((ROOT / "guests/src/sha256-merkle-path").glob("*.rs"))
    report = dict(commit=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                  elf_sha256=sha(image), raw_sha256=sha(args.raw.read_bytes()) if args.raw else None,
                  runner_sha256=sha((ROOT / "target/release/rvrun").read_bytes()),
                  source_sha256={str(s.relative_to(ROOT)): sha(s.read_bytes()) for s in sorted(set(sources))},
                  host=platform.node(), cpu_model=next(l for l in Path("/proc/cpuinfo").read_text().splitlines() if l.startswith("model name")),
                  cpu_max=Path("/sys/fs/cgroup/cpu.max").read_text().strip(),
                  qemu_version=subprocess.check_output([str(engine_path()), "--version"], env=engine_env(), text=True).splitlines()[0] if args.qemu else None,
                  rows=rows)
    (args.out / "measure.json").write_text(json.dumps(report, indent=2)+"\n")
    print(f"MERKLE_OUTPUTS_PASS rows={len(rows)} retired={min(r['retired'] for r in rows)}..{max(r['retired'] for r in rows)} strict4096={all(r['strict4096'] for r in rows)}")


if __name__ == "__main__":
    main()
