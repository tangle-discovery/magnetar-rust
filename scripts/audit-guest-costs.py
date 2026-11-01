#!/usr/bin/env python3
"""Count delivered guest instructions independently, then check every QEMU step.

QEMU supplies instruction semantics. The adapter implements only the commission
ECALL ABI. ECALLs are intercepted before retirement and explicitly charged one
cycle, including successful exit. No cryptographic output or cost answer is
supplied to QEMU. Histograms and an ordered trace digest retain attribution.
This is an execution measurement, never a lower bound for other guest programs.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
REF = ROOT / "artifacts/reference-rv64i"
sys.path.insert(0, str(REF))
sys.path.insert(0, str(REF / "frozen"))
sys.path.insert(0, str(REF / "corrected"))
from qemu_abi import RSP, elf, engine_env, engine_path, sha
from rvref import VM
from models import MODELS


class DigestLog:
    def __init__(self):
        self.digest = hashlib.sha256()
        self.records = 0

    def write(self, text):
        self.digest.update(text.encode())
        self.records += 1

    def flush(self):
        pass


def instruction_class(w):
    if w == 0x73:
        return "ecall"
    return {0x03: "load", 0x23: "store", 0x13: "op-imm", 0x33: "op",
            0x1b: "op-imm-32", 0x3b: "op-32", 0x37: "lui", 0x17: "auipc",
            0x6f: "jal", 0x67: "jalr", 0x63: "branch", 0x0f: "fence"}[w & 127]


def run_case(path, seed, out, label):
    image, entry, segs = elf(path)
    vm = VM(segs, entry, max_cycles=1 << 20)
    vm.input = seed
    sock_name = "magnetar-cost-" + uuid.uuid4().hex
    command = [str(engine_path()), "-machine", "none", "-cpu", "rv64i", "-m", "4G",
               "-accel", "tcg,thread=single", "-display", "none", "-monitor", "none",
               "-serial", "none", "-nodefaults", "-S", "-chardev",
               f"socket,path={sock_name},abstract=on,server=on,wait=off,id=gdb0",
               "-gdb", "chardev:gdb0", "-device", f"loader,file={path},cpu-num=0"]
    log = DigestLog()
    count = 0
    counts, pcs = Counter(), Counter()
    trace = hashlib.sha256()
    checkpoints, events = [], []
    output = bytearray()
    with (out / (label + ".qemu-stderr")).open("w+") as stderr:
        proc = subprocess.Popen(command, env=engine_env(), stdout=stderr, stderr=stderr)
        conn = socket.socket(socket.AF_UNIX)
        conn.settimeout(30)
        try:
            deadline = time.monotonic() + 300
            while True:
                if proc.poll() is not None:
                    stderr.seek(0)
                    raise RuntimeError(stderr.read())
                if time.monotonic() > deadline:
                    raise TimeoutError("QEMU startup")
                try:
                    conn.connect("\0" + sock_name)
                    break
                except ConnectionRefusedError:
                    time.sleep(.01)
            r = RSP(conn, log)
            r.cmd("qSupported")
            r.cmd("?")
            for v, flags, data, size in segs:
                assert r.memory(v, len(data)) == data
                assert r.memory(v + len(data), size - len(data)) == bytes(size - len(data))
            initial = [0] * 33
            initial[2], initial[32] = 0xfffff000, entry
            assert r.cmd("G" + struct.pack("<33Q", *initial).hex()) == "OK"
            regs = r.regs()
            while not vm.halted:
                if time.monotonic() > deadline:
                    raise TimeoutError("QEMU step budget")
                assert regs == vm.x + [vm.pc], (count, "register/pc mismatch", regs, vm.x, vm.pc)
                pc = vm.pc
                w = vm.fetch(pc)
                count += 1
                pcs[(pc, w)] += 1
                counts[instruction_class(w)] += 1
                trace.update(struct.pack("<QI", pc, w))
                if w == 0x73:
                    a0, a1, a7 = regs[10], regs[11], regs[17]
                    action = dict(cycle=count, pc=pc, a7=a7, a0=a0, a1=a1)
                    if a7 == 1:
                        r.put(10, 32)
                    elif a7 == 2:
                        value = int.from_bytes(seed[a0:a0+8].ljust(8, b"\0"), "little") if a0 < 32 else 0
                        r.put(10, value)
                    elif a7 == 3:
                        assert 1 <= a1 <= 8 and len(output) + a1 <= 1 << 20
                        emitted = a0.to_bytes(8, "little")[:a1]
                        output += emitted
                        action["append_hex"] = emitted.hex()
                    elif a7 == 93:
                        assert a0 == 0
                        action["halt"] = True
                    else:
                        raise AssertionError(("unknown ECALL", a7))
                    events.append(action)
                    vm.step()
                    if not vm.halted:
                        r.put(32, pc + 4)
                else:
                    reply = r.cmd("s")
                    assert reply.startswith(("T05", "S05")), (count, reply)
                    vm.step()
                regs = r.regs()
                assert regs == vm.x + [vm.pc], (count, "post-step mismatch", pc, hex(w), regs, vm.x, vm.pc)
                if count == 4096 or vm.halted:
                    checkpoints.append(dict(cycles=count, pc=regs[32], halted=vm.halted,
                                            output_bytes=len(output), registers_sha256=sha(struct.pack("<33Q", *regs))))
            assert output == vm.out == MODELS[path.stem](seed)
            for v, flags, data, size in segs:
                if flags & 1:
                    assert r.memory(v, len(data)) == data
            assert count == vm.cycles == sum(counts.values()) == sum(pcs.values())
        finally:
            conn.close()
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    trace_file = label + ".pc-counts.json"
    (out / trace_file).write_text(json.dumps([
        {"pc": pc, "instruction_hex": f"{word:08x}", "count": n}
        for (pc, word), n in sorted(pcs.items())], indent=2) + "\n")
    return dict(guest=path.stem, seed_hex=seed.hex(), seed_sha256=sha(seed),
                elf_sha256=sha(image), cycles=count, output_hex=output.hex(),
                qemu_argv=command, opcode_classes=dict(counts), ecall_events=events,
                checkpoints=checkpoints, ordered_pc_word_sha256=trace.hexdigest(),
                rsp_records=log.records, rsp_sha256=log.digest.hexdigest(),
                pc_cost_trace=trace_file, pc_cost_trace_sha256=sha((out / trace_file).read_bytes()),
                python_qemu_register_comparisons=count + 1, outputs_match=True,
                fits_4096=count <= 4096,
                scope="current guest cost; no universal ISA lower bound")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--fresh-seed", help="exact 32-byte hexadecimal seed, generated if omitted")
    args = p.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    fresh = bytes.fromhex(args.fresh_seed) if args.fresh_seed else secrets.token_bytes(32)
    assert len(fresh) == 32
    seeds = {"zero": bytes(32), "seq": bytes(range(32)), "fresh": fresh}
    report = dict(source_commit=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                  argv=sys.argv, qemu_version=subprocess.check_output([str(engine_path()), "--version"], env=engine_env(), text=True).splitlines()[0],
                  hashes={str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in [
                      Path(__file__), REF / "qemu_abi.py", REF / "corrected/rvref.py",
                      REF / "frozen/models.py", engine_path()]}, rows=[])
    for guest in ["keccak-f1600", "sha256-merkle-path"]:
        for label, seed in seeds.items():
            row = run_case((ROOT / "guests" / (guest + ".elf")).resolve(), seed, out, guest + "." + label)
            report["rows"].append(row)
            (out / "receipt.json").write_text(json.dumps(report, indent=2) + "\n")
            print(guest, label, row["cycles"], "QEMU_STEP_MATCH", flush=True)
    print("INDEPENDENT_GUEST_COST_PASS cases=6; commission impossibility UNKNOWN", flush=True)


if __name__ == "__main__":
    main()
