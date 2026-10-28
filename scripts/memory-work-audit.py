#!/usr/bin/env python3
"""Memory-only receipts: observed witness census and existing CLI falsifiers.

No stage timings or performance claims. Run from the repository root after
building --example memory_work_audit and the native release CLIs.
"""
import argparse
import copy
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return "UNKNOWN"


def validate(rows):
    if len(rows) != 4:
        raise ValueError("four census records required")
    names = [row.get("kind") for row in rows]
    if names != ["memory_input", "twist_work", "twist_work", "memory_materializations"]:
        raise ValueError("missing census kind")
    if [rows[i].get("stage") for i in [1, 2]] != ["twist_regs", "twist_ram"]:
        raise ValueError("missing memory stage")
    for row in rows:
        for key, value in row.items():
            values = value if isinstance(value, list) else [value]
            for v in values:
                if isinstance(v, float) and not math.isfinite(v):
                    raise ValueError("non-finite data")
                if key.startswith(("observed_", "modeled_")):
                    if type(v) is not int or v < 0:
                        raise ValueError("work/capacity counter must be nonnegative integer")
    first = rows[0]
    t = first["padded_T"]
    if type(t) is not int or t < 8 or t & (t - 1):
        raise ValueError("invalid padded trace")
    if first["observed_record_len"] != t or first["observed_record_capacity"] < t:
        raise ValueError("record shape mismatch")
    for row in rows[1:3]:
        if row["T"] != t or not row["observed_distinct_sequence_addresses"]:
            raise ValueError("twist trace mismatch")
        if row["modeled_largest_eh_payload_bytes"] <= 0:
            raise ValueError("missing address kernel")


def ruler_check():
    # A known-good minimal receipt must pass; omit data, NaN, early exit and
    # delivered verdict text must fail in the independent data reader.
    good = [
        {"kind": "memory_input", "padded_T": 8, "observed_record_len": 8,
         "observed_record_capacity": 8},
        {"kind": "twist_work", "stage": "twist_regs", "T": 8,
         "observed_distinct_sequence_addresses": [1, 1, 1],
         "modeled_largest_eh_payload_bytes": 16},
        {"kind": "twist_work", "stage": "twist_ram", "T": 8,
         "observed_distinct_sequence_addresses": [1, 1],
         "modeled_largest_eh_payload_bytes": 16},
        {"kind": "memory_materializations", "modeled_store_xfold_payload_bytes": 8192},
    ]
    validate(good)
    bad_nan = copy.deepcopy(good)
    bad_nan[3]["modeled_store_xfold_payload_bytes"] = float("nan")
    missing = copy.deepcopy(good)
    del missing[1]["modeled_largest_eh_payload_bytes"]
    for bad in [good[:-1], [], bad_nan, missing, [{"verdict": "PASS"}]]:
        try:
            validate(bad)
        except (ValueError, KeyError):
            continue
        raise RuntimeError("ruler accepted degraded receipt")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--large-census", action="store_true",
                        help="execute/census true-trace e20; never prove that rung")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    os.chdir(root)
    ruler_check()
    receipt = {"kind": "memory_audit_receipt", "ruler": "known-good passed; 5 degraded rejected",
               "source_base": "9a945f651e3b2f2e1b1e78901c497ea10b9872e5",
               "instrumented_revision": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
               "commands": [], "cases": [], "sha256": {},
               "hardware": {"cpuinfo": read("/proc/cpuinfo").split("\n\n")[0],
                            "cpu_max": read("/sys/fs/cgroup/cpu.max"),
                            "cpuset": read("/sys/fs/cgroup/cpuset.cpus.effective"),
                            "memory_max": read("/sys/fs/cgroup/memory.max")},
               "MAGNETAR_THREADS": os.environ.get("MAGNETAR_THREADS", "UNSET"),
               "stage_wall_s": "UNKNOWN", "stage_cpu_s": "UNKNOWN",
               "stage_current_end_rss_kib": "UNKNOWN", "stage_sampled_peak_rss_kib": "UNKNOWN",
               "process_cumulative_hwm_kib": "UNKNOWN", "actual_active_prover_workers": "UNKNOWN"}
    paths = ["target/release/examples/memory_work_audit", "target/release/rvrun",
             "target/release/magnetar-prove", "target/release/magnetar-preprocess",
             "target/release/magnetar-verify", "crates/mprove/examples/memory_work_audit.rs",
             "scripts/memory-work-audit.py", "crates/mprove/src/memwire.rs",
             "crates/mprove/src/memwire_stages.rs", "crates/mprove/src/memstages.rs",
             "crates/mprove/src/memstages_stages.rs", "Cargo.toml", "Cargo.lock"]
    for path in paths:
        receipt["sha256"][path] = sha(path)
    seed = bytes([7] * 32)
    (out / "seed.bin").write_bytes(seed)
    receipt["input_hex"] = seed.hex()
    receipt["input_sha256"] = sha(out / "seed.bin")

    def run(label, argv):
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=300)
        (out / (label + ".stdout.log")).write_text(proc.stdout)
        (out / (label + ".stderr.log")).write_text(proc.stderr)
        receipt["commands"].append({"label": label, "argv": argv, "cwd": str(root), "exit": proc.returncode})
        return proc

    cases = ["guests/committed/fibonacci.elf", "guests/wide/w-shiftimm-64.elf",
             "guests/wide/w-shiftimm-32.elf", "guests/wide/w-shiftreg-sweep.elf",
             "guests/wide/w-store-parity.elf", "guests/scale/bin/tapeflood-scale.e12.elf"]
    if args.large_census:
        cases.append("guests/scale/bin/memrotate-scale.e20.elf")
    for idx, elf in enumerate(cases):
        label = f"case{idx}"
        receipt["sha256"][elf] = sha(elf)
        budget = 1 << (20 if "e20" in elf else 12)
        census = run(label + "-census", [paths[0], elf, seed.hex(), str(budget)])
        if census.returncode:
            raise RuntimeError(census.stderr)
        rows = [json.loads(line) for line in census.stdout.splitlines()]
        validate(rows)
        ref = run(label + "-rvrun", [paths[1], elf, seed.hex(), "--cycles", str(1 << 24)])
        if ref.returncode:
            raise RuntimeError(ref.stderr)
        retired = int(re.search(r"cycles: (\d+)", ref.stderr)[1])
        if retired != rows[0]["retired_rv64i"] or len(bytes.fromhex(ref.stdout.strip())) != rows[0]["output_bytes"]:
            raise RuntimeError("independent in-tree interpreter/census disagreement")
        case = {"elf": elf, "census": rows, "interpreter_retired": retired}
        # Full proof/verify on static and register shifts (including W) and
        # every store width. Tape proof coverage is the existing v6 smoke.
        if idx in [1, 2, 3, 4]:
            vk, proof, public = [str(out / f"{label}.{ext}") for ext in ["vk", "proof", "json"]]
            pp = run(label + "-preprocess", [paths[3], "--program", elf, "--vk", vk])
            pr = run(label + "-prove", [paths[2], "--program", elf, "--input", str(out / "seed.bin"),
                                      "--cycles", str(budget), "--proof", proof, "--public", public])
            vf = run(label + "-verify", [paths[4], "--vk", vk, "--cycles", str(budget),
                                       "--proof", proof, "--public", public])
            if any(p.returncode for p in [pp, pr, vf]):
                raise RuntimeError("honest router CLI failed")
            if json.loads(Path(public).read_text())["output"] != ref.stdout.strip():
                raise RuntimeError("prover output/interpreter disagreement")
            case["native_honest"] = "preprocess/prove/verify accepted; output matches in-tree interpreter"
        receipt["cases"].append(case)
        (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    # Existing legal-ABI regressions distinguish interpreter success from
    # the production RAM projection's clean completeness rejections.
    receipt["coverage_falsifiers"] = []
    for label, elf, expected in [
        ("cell0", "guests/wide/f-store-cell0.elf", "makes RAM cell 0 nonzero"),
        ("alias", "guests/wide/f-access-alias.elf", "aliases RAM cell"),
    ]:
        receipt["sha256"][elf] = sha(elf)
        ref = run(label + "-rvrun", [paths[1], elf, seed.hex(), "--cycles", "4096"])
        pr = run(label + "-prove", [paths[2], "--program", elf, "--input", str(out / "seed.bin"),
                                  "--cycles", "4096", "--proof", str(out / (label + ".proof")),
                                  "--public", str(out / (label + ".json"))])
        if ref.returncode != 0 or pr.returncode != 1 or expected not in pr.stderr:
            raise RuntimeError("RAM coverage falsifier did not reproduce")
        receipt["coverage_falsifiers"].append({"elf": elf, "interpreter_exit": 0,
                                               "prover_exit": 1, "error": pr.stderr.strip()})
    for idx, bad_seed in enumerate(["00", "x" * 64]):
        bad = run("bad-input" + str(idx), [paths[0], cases[0], bad_seed, "4096"])
        if bad.returncode == 0:
            raise RuntimeError("census accepted malformed seed")
    (out / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(f"MEMORY_AUDIT_OK cases={len(cases)}; no stage timing or performance gain claimed")


if __name__ == "__main__":
    main()
