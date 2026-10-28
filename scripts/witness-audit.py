#!/usr/bin/env python3
"""Bind read-only witness census and small native completeness falsifiers.

First build release CLIs and `cargo build --release --offline --locked -p mprove
--example witness-work-census`. No performance claims or global stage timers here.
"""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def text_file(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return "UNKNOWN"


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def addi(rd, rs, imm):
    return ((imm & 4095) << 20) | (rs << 15) | (rd << 7) | 0x13


def slli(rd, rs, bits):
    return (bits << 20) | (rs << 15) | (1 << 12) | (rd << 7) | 0x13


def sd(rs, base):
    return (rs << 20) | (base << 15) | (3 << 12) | 0x23


def elf_bytes(words):
    code = b"".join(struct.pack("<I", w) for w in words)
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 243, 1, 0x1000,
                         64, 0, 0, 64, 56, 1, 0, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 128, 0x1000, 0x1000,
                       len(code), len(code), 1)
    return (header + phdr).ljust(128, b"\0") + code


def small_reference(words):
    """Independent sequential semantics for these four RV64I opcodes only.

    This is a falsifier oracle, not the required Spike/QEMU reference claim.
    """
    regs, memory = [0] * 32, {}
    regs[2] = 0xfffff000
    for retired, insn in enumerate(words, 1):
        op, rd, rs1, rs2 = insn & 127, (insn >> 7) & 31, (insn >> 15) & 31, (insn >> 20) & 31
        f3 = (insn >> 12) & 7
        if op == 0x13 and f3 == 0:
            imm = insn >> 20
            imm -= 4096 if imm & 2048 else 0
            regs[rd] = (regs[rs1] + imm) & ((1 << 64) - 1)
        elif op == 0x13 and f3 == 1:
            assert insn >> 26 == 0
            regs[rd] = (regs[rs1] << ((insn >> 20) & 63)) & ((1 << 64) - 1)
        elif op == 0x23 and f3 == 3:
            assert ((insn >> 25) << 5 | ((insn >> 7) & 31)) == 0
            address = regs[rs1]
            assert address % 8 == 0 and address + 8 <= 1 << 32
            assert not (0x1000 <= address < 0x1000 + 4 * len(words))
            memory[address] = regs[rs2]
        elif insn == 0x73:
            assert regs[17] == 93 and regs[10] == 0
            return {"retired": retired, "output_hex": "", "word_memory": memory}
        else:
            raise ValueError(f"unsupported oracle instruction {insn:08x}")
        regs[0] = 0
    raise ValueError("no successful exit")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    os.chdir(root)
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["MAGNETAR_THREADS"] = "2"
    env["RAYON_NUM_THREADS"] = "2"
    report = {
        "kind": "evidence", "source": git("rev-parse", "HEAD"),
        "tree_changes": git("status", "--porcelain"),
        "branch": git("branch", "--show-current"),
        "hardware": {"platform": platform.platform(),
                     "cpu_model": next((s.split(":", 1)[1].strip() for s in text_file("/proc/cpuinfo").splitlines() if s.startswith("model name")), "UNKNOWN"),
                     "affinity": sorted(os.sched_getaffinity(0)),
                     "cpu_max": text_file("/sys/fs/cgroup/cpu.max"),
                     "memory_max": text_file("/sys/fs/cgroup/memory.max"),
                     "cpuset": text_file("/sys/fs/cgroup/cpuset.cpus.effective")},
        "environment": {k: env.get(k, "UNSET") for k in ["MAGNETAR_THREADS", "RAYON_NUM_THREADS", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_PROFILE_RELEASE_OPT_LEVEL"]},
        "binaries": {}, "commands": [], "falsifiers": [], "workloads": [],
    }
    for name in ["magnetar-prove", "magnetar-preprocess", "magnetar-verify", "examples/witness-work-census"]:
        report["binaries"][name] = sha(root / "target/release" / name)

    def run(label, argv, timeout=120):
        result = subprocess.run(argv, text=True, capture_output=True, env=env, timeout=timeout)
        log = out / (label + ".log")
        log.write_text(result.stdout + result.stderr)
        row = {"label": label, "argv": [str(x) for x in argv], "exit": result.returncode,
               "log": log.name, "log_sha256": sha(log)}
        report["commands"].append(row)
        return result

    census = str(root / "target/release/examples/witness-work-census")
    for a in [8, 15]:
        result = run(f"geometry-a{a}-t20", [census, "--geometry", str(a), "20"])
        if result.returncode:
            raise RuntimeError(result.stderr)
    zerohex = "00" * 32
    for budget in [1, 4096, 1048576]:
        guest = root / "guests/committed/fibonacci.elf"
        run(f"fibonacci-budget{budget}", [census, str(guest), zerohex, str(budget)])
    for guest in sorted((root / "guests").glob("*.elf")):
        result = run("guest-" + guest.stem, [census, str(guest), zerohex, "4096"])
        report["workloads"].append({"elf": str(guest.relative_to(root)),
            "elf_sha256": sha(guest), "seed_sha256": hashlib.sha256(bytes(32)).hexdigest(),
            "exit": result.returncode, "execution": result.stdout.splitlines()[0] if result.stdout else "UNKNOWN"})
    scale = root / "guests/scale/bin/fibonacci-scale.e20.elf"
    scalehex = "cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2"
    result = run("scale-fibonacci-e20", [census, str(scale), scalehex, "1048576"])
    report["workloads"].append({"elf": str(scale.relative_to(root)),
        "elf_sha256": sha(scale), "seed_hex": scalehex,
        "seed_sha256": hashlib.sha256(bytes.fromhex(scalehex)).hexdigest(),
        "exit": result.returncode, "execution": result.stdout.splitlines()[0] if result.stdout else "UNKNOWN",
        "scope": "micro execution and shape only; no witness materialization or completed proof"})
    end = [addi(17, 0, 93), addi(10, 0, 0), 0x73]
    programs = {
        "store-cell-zero": [addi(5, 0, 7), sd(5, 0), *end],
        "alias-words": [addi(5, 0, 1), slli(5, 5, 31), addi(5, 5, 8),
                        addi(6, 0, 3), slli(6, 6, 30), addi(6, 6, 8),
                        addi(7, 0, 1), sd(7, 5), sd(7, 6), *end],
        "tiny-exit-budget1": end,
    }
    seed = out / "seed.bin"
    seed.write_bytes(bytes(32))
    for name, words in programs.items():
        path = out / (name + ".elf")
        path.write_bytes(elf_bytes(words))
        budget = 1 if name == "tiny-exit-budget1" else 64
        run(name + "-census", [census, str(path), zerohex, str(budget)])
        result = run(name + "-prove", [str(root / "target/release/magnetar-prove"),
            "--program", str(path), "--input", str(seed), "--cycles", str(budget),
            "--proof", str(out / (name + ".proof")), "--public", str(out / (name + ".json"))])
        item = {"name": name, "elf_sha256": sha(path), "seed_sha256": sha(seed),
                "oracle": small_reference(words), "budget": budget, "prove_exit": result.returncode,
                "native_diagnostic": result.stderr.strip(), "proof_completed": result.returncode == 0}
        if result.returncode == 0:
            pp = run(name + "-preprocess", [str(root / "target/release/magnetar-preprocess"), "--program", str(path), "--vk", str(out / (name + ".vk"))])
            vf = run(name + "-verify", [str(root / "target/release/magnetar-verify"), "--vk", str(out / (name + ".vk")),
                "--cycles", str(budget), "--proof", str(out / (name + ".proof")), "--public", str(out / (name + ".json"))])
            item.update(preprocess_exit=pp.returncode, verify_exit=vf.returncode, proof_sha256=sha(out / (name + ".proof")))
        report["falsifiers"].append(item)
    def stage(path, point, label):
        with open(path) as stream:
            return float(next(r["seconds"] for r in csv.DictReader(stream)
                              if r["guest"] == "verify-scale" and r["point_log2_t"] == str(point) and r["stage"] == label))
    before = stage("benches/c3-scale-20261020/stages.csv", 16, "prove_vs")
    after = [stage("benches/after-vsouter/stages.csv", p, "vs:outer") for p in [12, 14, 16]]
    report["historical"] = {
        "scope": "archived measurements, not new native timing or a referee ruling",
        "doublings_14_to_16": 2, "after_seconds_12_14_16": after,
        "raw_ratio_14_to_16": after[2] / after[1],
        "per_doubling_14_to_16": (after[2] / after[1]) ** 0.5,
        "before_after_16": before / after[2],
        "bound_files": {p: sha(root / p) for p in ["benches/after-vsouter/summary.csv", "benches/after-vsouter/stages.csv", "benches/c3-scale-20261020/stages.csv", "CHECK-DISPUTE.md"]},
        "rc3": "112c26573e242ca91f60ab1f885e1ca956c6faac",
        "rc3_cargo_toml": git("show", "112c26573e242ca91f60ab1f885e1ca956c6faac:Cargo.toml"),
        "rc3_historical_binary_digest": "UNKNOWN",
        "mounted_2341s_at_2pow21_padded_cycles_per_s": 2 ** 21 / 2341,
        "cross_host_paper_7point2M_over_rc2_948_to_1203": [7200000 / 1203, 7200000 / 948],
        "comparison_limit": "different hosts, scale and scope; arithmetic diagnosis only, no measured speedup",
        "referee_dispute_c309bb08b9af": "OPEN",
    }
    (out / "receipt.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"receipt": str(out / "receipt.json"), "commands": len(report["commands"]),
                      "falsifiers": report["falsifiers"]}, indent=2))


if __name__ == "__main__":
    main()
