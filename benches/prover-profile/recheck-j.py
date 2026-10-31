#!/usr/bin/env python3
"""Reconcile compact native receipts. This is not a soundness evaluator."""
import json
import math
from pathlib import Path
import re
import sys

TOP = ["guest_exec", "build_vs", "prepare_pcs", "prove_vs", "twist_regs", "twist_ram", "tape", "scan", "state", "shift", "store", "shout", "assemble", "pcs", "rom_open", "ram0_open", "serialize"]


def load(path):
    text = Path(path).read_text()
    if text.startswith("```"):
        text = text.split("\n", 1)[1].rsplit("\n```", 1)[0]
    return json.loads(text)


def check(packet):
    assert packet["trace"]["records"] == 1 << 20
    assert packet["trace"]["active_micro_rows"] > 1 << 19
    assert packet["baseline"]["meta"]["source"] == "9d14b0f33acc65b8ab4d87ec9168eb95f94e58ed"
    for name in ["baseline", "instrumented"]:
        run = packet[name]
        final = run["final"]
        assert final["exit_code"] == 0
        assert [r["stage"] for r in run["boundaries"]] == TOP
        assert all(math.isfinite(final[k]) and final[k] > 0 for k in ["elapsed_s", "cpu_s", "rss_kib_lifetime_peak"])
        assert abs(final["cpu_s"] - final["last_proc"]["cpu_s"]) <= 0.1
        last_wall = last_cpu = 0
        costs = {}
        for row in run["boundaries"]:
            event = row["event"]
            cpu = event["snapshot"]["cpu_s"]
            if name == "instrumented":
                resource = row["resource_event"]["line"]
                match = re.search(r"cpu_total_s=(\S+)", resource)
                assert match
                cpu = float(match[1])
            wall = event["wall_s"]
            assert math.isfinite(cpu) and cpu >= last_cpu and wall >= last_wall
            costs[row["stage"]] = (wall - last_wall, cpu - last_cpu)
            last_wall, last_cpu = wall, cpu
        assert last_cpu <= final["cpu_s"]
        pair_wall = sum(costs[s][0] for s in ["prove_vs", "tape"])
        pair_cpu = sum(costs[s][1] for s in ["prove_vs", "tape"])
        rival_wall = sum(costs[s][0] for s in ["prepare_pcs", "pcs"])
        rival_cpu = sum(costs[s][1] for s in ["prepare_pcs", "pcs"])
        assert pair_wall > rival_wall and pair_cpu > rival_cpu
        assert pair_wall / last_wall > 0.5 and pair_cpu / last_cpu > 0.5
        print(f"{name}: VS_TAPE_DOMINATES_TIME wall_share={pair_wall / last_wall:.6f} cpu_share={pair_cpu / last_cpu:.6f}")
    assert packet["outputs"]["baseline_proof_sha256"] == packet["outputs"]["instrumented_proof_sha256"]
    print("NATIVE_RECEIPTS_RECONCILED unsafe-baseline diagnostics; security unestablished")


if __name__ == "__main__":
    check(load(sys.argv[1]))
