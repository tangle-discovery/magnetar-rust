#!/usr/bin/env python3
"""Check the completed pre-macro joint-v5 E20 packet; never build or prove.

Fresh verification uses the archived verifier with only key/proof/public paths.
It is not a new kernel-enforced filesystem-denial experiment or a security proof.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
import struct
import subprocess

PACKET = "005231c69a078de54085288a21a5124f52a7334e"
SOURCE = "62beb81228ceee4b4e23e453912b254a4f4640a5"
BASE = "artifacts/prover-rate/d/joint-v5-e20/"
NAMES = ["requested-cycles", "VS", "registers", "RAM", "tape", "scan",
         "state", "shift", "store", "Shout", "Mosaic"]


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check(repo, work):
    def blob(ref, path):
        return subprocess.check_output(["git", "-C", str(repo), "show", ref + ":" + path])

    def data(name):
        return blob(PACKET, BASE + name)

    def read(name):
        return json.loads(data(name))

    freeze, receipt = read("freeze.json"), read("receipt.json")
    meta, final = read("e20/native/meta.json"), read("e20/native/final.json")
    trace, identity = read("e20/trace.json"), read("e20/identity.json")
    need(freeze["source_commit"] == receipt["source"] == meta["source"] == SOURCE,
         "source identity mismatch")
    tree = subprocess.check_output(["git", "-C", str(repo), "rev-parse", SOURCE + ":crates"], text=True).strip()
    need(tree == freeze["crates_tree"] == receipt["crates_tree"], "production tree mismatch")
    for path, expected in freeze["source_files"].items():
        need(digest(blob(SOURCE, path)) == expected, "source blob changed: " + path)
    for name, expected in freeze["frozen_binaries"].items():
        need(digest(data("frozen-bin/" + name)) == expected, "frozen binary mismatch")
        need(digest(data("e20/frozen-bin/" + name)) == expected, "timed binary mismatch")
    need(meta["binary"]["sha256"] == receipt["prover_sha256"] ==
         freeze["frozen_binaries"]["magnetar-prove"], "native prover mismatch")
    need(digest(data("e20/frozen-bin/trace-receipt")) == freeze["probe"]["binary_sha256"],
         "trace probe mismatch")
    need(identity["protocol"] == "totalpcs-v5" and identity["cycles"] == 1048576,
         "wrong protocol/regime")
    need(final["complete"] is True and final["exit_code"] == 0, "native run incomplete")
    need(trace == freeze["preflight_trace"] == receipt["trace"], "trace mismatch")
    need((trace["records"], trace["retired_rv64i"], trace["halted_rows"]) ==
         (1048576, 732652, 315924), "workload occupancy changed")
    need(trace["active_fraction"] == trace["active_micro_rows"] / trace["records"], "occupancy fraction")
    program = blob(SOURCE, "guests/scale/bin/fibonacci-scale.e20.elf")
    seed = data("input.bin")
    need(digest(program) == identity["elf_sha256"] == freeze["E20_program_sha256"], "ELF mismatch")
    need(digest(seed) == identity["input_sha256"] == freeze["input_sha256"], "seed mismatch")
    public = read("e20/public.json")
    need(public == {"program": digest(program), "input": seed.hex(), "output": trace["output"]},
         "public statement mismatch")
    iterations = [line.split(",") for line in blob(SOURCE, "guests/scale/calib.csv").decode().splitlines()
                  if line.startswith("fibonacci-scale,20,")]
    need(int(iterations[-1][2]) == freeze["independent_fibonacci_iterations"], "iteration count changed")
    x, y = int.from_bytes(seed[8:16], "little"), int.from_bytes(seed[16:24], "little")
    for _ in range(int(iterations[-1][2])):
        x, y = y, (x + y) & ((1 << 64) - 1)
    need(x.to_bytes(8, "little").hex() == public["output"], "independent scalar output mismatch")

    raw = data("e20/proof.bin")
    magic, version, log_t, retired = struct.unpack_from("<4sIII", raw)
    need(magic == b"MAGP" and log_t == 20 and retired == 732652, "proof header mismatch")
    parts, position = [], 16
    for name in NAMES:
        length, = struct.unpack_from("<I", raw, position)
        position += 4
        need(position + length <= len(raw), "truncated section")
        parts.append({"name": name, "offset": position, "bytes": length})
        position += length
    need(position == len(raw) == 60 + sum(p["bytes"] for p in parts), "proof framing mismatch")
    need(struct.unpack_from("<I", raw, parts[0]["offset"])[0] == 1048576, "requested cycles mismatch")
    anatomy = {"proof_bytes": len(raw), "framing_bytes": 60, "sections": parts, "sha256": digest(raw)}
    need(anatomy == read("proof-anatomy.json"), "saved proof anatomy mismatch")
    need(len(raw) == receipt["proof_bytes"] and digest(raw) == receipt["proof_sha256"], "proof receipt mismatch")
    need(len(data("e20/vk.bin")) == receipt["VK_bytes"] == 155, "VK length mismatch")
    for key, actual in [("wall_s", final["elapsed_s"]), ("cpu_s", final["cpu_s"]),
                        ("kernel_peak_RSS_KiB", final["rss_kib_lifetime_peak"])]:
        need(receipt[key] == actual, "lifetime receipt mismatch: " + key)
    need(math.isclose(final["cpu_user_s"] + final["cpu_system_s"], final["cpu_s"]), "kernel CPU sum")

    scope = {"__name__": "pinned_root_ruler"}
    exec(compile(blob(SOURCE, "benches/prover-profile/reconcile_j.py"), SOURCE + ":reconcile_j.py", "exec"), scope)
    events = [json.loads(line) for line in data("e20/native/events.jsonl").splitlines()]
    samples = [json.loads(line) for line in data("e20/native/samples.jsonl").splitlines()]
    stages = scope["reconcile"](meta, final, events, samples, trace, SOURCE, 20, "totalpcs-v5")
    need(stages == read("e20/stages.json"), "raw stage accounting differs from saved stages")
    need(math.isclose(sum(s["wall_s_arrival"] for s in stages["stages"]), final["elapsed_s"]), "stage wall sum")
    need(math.isclose(sum(s["cpu_s_sampled"] for s in stages["stages"]), final["cpu_s"]), "stage CPU sum")
    need(b"PASS=14 FAIL=0 SKIP=0" in data("selfcheck.log") and data("selfcheck.exit").strip() == b"0",
         "full selfcheck receipt missing")
    need(b"NATIVE_CURRENT_BINDING_PASS" in data("current-binding.log"), "binding receipt missing")
    commands = [json.loads(line) for line in data("commands.jsonl").splitlines()]
    start = read("once-launch.json")["start_unix"]
    preparation = [c for c in commands if c["start_unix"] < start]
    need(preparation and all(c["end_unix"] <= start and c["exit_code"] == c["expected_exit"]
                             for c in preparation), "recorded preparation overlaps launch or failed")

    # Only archived verification, never invoke the archived prover or controller.
    work.mkdir(parents=True, exist_ok=False)
    verifier = work / "magnetar-verify"
    verifier.write_bytes(data("frozen-bin/magnetar-verify"))
    verifier.chmod(0o500)
    inputs = work / "verify-inputs"
    inputs.mkdir()
    for name in ["proof.bin", "vk.bin", "public.json", "source-G.bin", "source-ROM.bin",
                 "source-RAM0.bin", "shared-terminal.bin", "changed-input.json", "changed-public.json"]:
        value = data("e20/" + name)
        if name.endswith(".bin") and name != "vk.bin":
            need(len(value) == len(raw), "changed proof lost codec length")
        (inputs / name).write_bytes(value)
    (inputs / "other-vk.bin").write_bytes(data("gate/vk.bin"))
    flipped = bytearray(raw)
    flipped[len(flipped) // 2] ^= 1
    (inputs / "flipped.bin").write_bytes(flipped)
    cases = [("honest", "proof.bin", "public.json", "vk.bin", 1048576, 0)]
    for label in ["source-G", "source-ROM", "source-RAM0", "shared-terminal"]:
        cases.append((label, label + ".bin", "public.json", "vk.bin", 1048576, 1))
    cases += [("changed-input", "proof.bin", "changed-input.json", "vk.bin", 1048576, 1),
              ("changed-output", "proof.bin", "changed-public.json", "vk.bin", 1048576, 1),
              ("changed-request", "proof.bin", "public.json", "vk.bin", 1048575, 1),
              ("cross-program-key", "proof.bin", "public.json", "other-vk.bin", 1048576, 1),
              ("changed-proof", "flipped.bin", "public.json", "vk.bin", 1048576, 1)]
    outcomes = []
    for label, proof, pub, vk, cycles, expected in cases:
        argv = [str(verifier), "--vk", vk, "--cycles", str(cycles), "--proof", proof, "--public", pub]
        process = subprocess.run(argv, cwd=inputs, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        (work / (label + ".log")).write_bytes(process.stdout)
        need(process.returncode == expected, "fresh verifier result changed: " + label)
        if expected:
            need(b"REJECT" in process.stdout, "missing rejection diagnostic: " + label)
        outcomes.append({"label": label, "exit_code": process.returncode, "log_sha256": digest(process.stdout)})
    budget = 12 / 7.54
    return {"result": "JOINT_E20_SOURCE_AND_FRESH_VERIFY_PASS", "packet": PACKET, "source": SOURCE,
            "crates_tree": tree, "source_files_verified": len(freeze["source_files"]),
            "prover_sha256": receipt["prover_sha256"], "proof_sha256": digest(raw), "trace": trace,
            "wall_s": final["elapsed_s"], "cpu_s": final["cpu_s"],
            "kernel_peak_RSS_KiB": final["rss_kib_lifetime_peak"], "proof_bytes": len(raw), "VK_bytes": 155,
            "nominal_trace_cycles_per_s": trace["records"] / final["elapsed_s"],
            "genuine_retirements_per_s": retired / final["elapsed_s"],
            "whole_core_us_per_trace_cycle": final["cpu_s"] * 1e6 / trace["records"],
            "inferred_paper_whole_cycle_core_us_budget": budget,
            "stage_accounting": stages, "fresh_verification": outcomes,
            "recorded_preparation_commands_before_launch": len(preparation),
            "timing_overlap_limit": "Original build/selfcheck timestamps are not in commands.jsonl; their ordering is the leaf's assertion, not independently recovered from archive mtimes.",
            "scope": "one pre-macro joint-v5 E20 diagnostic; sampled stages/nested clocks/hardware/workload caveats retained",
            "paper_corresponding_counts": "UNKNOWN", "current_source_field_counts": "UNKNOWN",
            "fresh_kernel_filesystem_denial_test": False, "full_system_established_bits": 0,
            "target_bits": 120, "dispute": "c309bb08b9af OPEN"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = check(args.repo.resolve(), args.work.resolve())
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + "\n")
    print(result["result"], "source_files=" + str(result["source_files_verified"]), "honest=1 rejections=9 established_bits=0")


if __name__ == "__main__":
    main()
