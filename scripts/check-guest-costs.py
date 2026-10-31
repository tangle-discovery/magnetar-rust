#!/usr/bin/env python3
"""Calibrate the independent counter and check native CLI halt boundaries."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import struct
import subprocess

SPEC = importlib.util.spec_from_file_location("cost_audit", Path(__file__).with_name("audit-guest-costs.py"))
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)
from rvasm import asm, write_elf


def validate(row, root):
    assert type(row["cycles"]) is int and row["cycles"] > 0
    assert row["cycles"] == sum(row["opcode_classes"].values())
    path = root / row["pc_cost_trace"]
    data = path.read_bytes()
    assert audit.sha(data) == row["pc_cost_trace_sha256"]
    assert row["cycles"] == sum(item["count"] for item in json.loads(data))
    assert row["ecall_events"][-1]["halt"]
    assert row["ecall_events"][-1]["cycle"] == row["cycles"]
    assert row["checkpoints"][-1]["halted"]
    assert row["outputs_match"]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--isa-receipt", type=Path, required=True)
    args = p.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    report = dict(source_commit=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=audit.ROOT, text=True).strip(),
                  argv=[__file__, "--out", str(out), "--isa-receipt", str(args.isa_receipt)], commands=[])
    # Three instructions, no branch or guest model: explicitly count exit ECALL.
    words = [asm("addi", "a0", "zero", 0), asm("addi", "a7", "zero", 93), asm("ecall")]
    path = out / "calibration-halt3.elf"
    write_elf(path, [{"vaddr": 0x1000, "flags": 5, "data": struct.pack("<3I", *words)}], 0x1000)
    audit.MODELS[path.stem] = lambda seed: b""
    row = audit.run_case(path, bytes(32), out, "calibration")
    validate(row, out)
    assert row["cycles"] == 3
    for bad in [dict(row, cycles=None), dict(row, cycles=2),
                dict(row, opcode_classes={"op-imm": 2}), dict(row, ecall_events=[])]:
        try:
            validate(bad, out)
        except (AssertionError, KeyError, IndexError, TypeError):
            continue
        raise AssertionError("degraded cost report accepted")
    report["calibration"] = row
    report["calibration_elf_hex"] = path.read_bytes().hex()
    report["degraded_reports_rejected"] = 4
    runner = (audit.ROOT / "target/release/rvrun").resolve()
    report["runner_sha256"] = audit.sha(runner.read_bytes())
    report["checker_sha256"] = audit.sha(Path(__file__).read_bytes())

    def check(path, seed, count, output):
        for budget in sorted({max(1, count-1), count, count+1, 4096}):
            argv = [str(runner), str(path), seed, "--cycles", str(budget)]
            r = subprocess.run(argv, text=True, capture_output=True, check=False)
            result = dict(argv=argv, exit=r.returncode, stdout=r.stdout, stderr=r.stderr)
            report["commands"].append(result)
            if budget < count:
                assert r.returncode != 0 and not r.stdout
                assert "did not halt" in r.stderr
            else:
                assert r.returncode == 0 and r.stdout.strip() == output
                assert r.stderr.strip() == "cycles: " + str(count)

    check(path, bytes(32).hex(), 3, "")
    isa = json.loads(args.isa_receipt.read_text())
    assert len(isa["rows"]) == 6
    report["isa_receipt_sha256"] = audit.sha(args.isa_receipt.read_bytes())
    for row in isa["rows"]:
        validate(row, args.isa_receipt.parent)
        path = (audit.ROOT / "guests" / (row["guest"] + ".elf")).resolve()
        assert row["elf_sha256"] == audit.sha(path.read_bytes())
        check(path, row["seed_hex"], row["cycles"], row["output_hex"])
    (out / "receipt.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"GUEST_COST_CALIBRATION_PASS cycles=3 degraded=4 native_boundaries={len(report['commands'])}")


if __name__ == "__main__":
    main()
