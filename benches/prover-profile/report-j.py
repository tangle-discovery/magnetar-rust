#!/usr/bin/env python3
"""Read native receipts as data; do not sum independently-clocked submarks."""
import argparse
import json
import math
from pathlib import Path
import re

TOP = ["guest_exec", "build_vs", "prepare_pcs", "prove_vs", "twist_regs",
       "twist_ram", "tape", "scan", "state", "shift", "store", "shout",
       "assemble", "pcs", "rom_open", "ram0_open", "serialize"]


def finite(value):
    if not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise ValueError(f"invalid nonnegative resource counter: {value!r}")
    return value


def analyze(root):
    meta = json.loads((root / "meta.json").read_text())
    events = [json.loads(s) for s in (root / "events.jsonl").read_text().splitlines()]
    samples = [json.loads(s) for s in (root / "samples.jsonl").read_text().splitlines()]
    final_path = root / "final.json"
    final = json.loads(final_path.read_text()) if final_path.exists() else None
    resource = {}
    coarse = []
    for event in events:
        line = event["line"]
        m = re.match(r"\[c3-resource-j\] (\S+) wall_total_s=(\S+) cpu_total_s=(\S+) lifetime_peak_rss_kib=(\S+)", line)
        if m:
            resource[m[1]] = {"wall": finite(float(m[2])), "cpu": finite(float(m[3])),
                              "lifetime_hwm_kib": finite(int(m[4]))}
        m = re.match(r"\[c3-timing\]\s+(\S+)\s+", line)
        if m and m[1] in TOP:
            coarse.append((m[1], event))
    labels = [name for name, _ in coarse]
    if labels != TOP[:len(labels)]:
        raise ValueError("missing, duplicated, or reordered coarse stage markers")
    last_wall = 0
    last_cpu = 0
    last_internal = None
    last_kernel_hwm = 0
    rows = []
    for name, event in coarse:
        snap = event.get("snapshot")
        if snap is None:
            raise ValueError("marker lacks independent /proc snapshot")
        wall = finite(event["wall_s"])
        cpu = finite(resource[name]["cpu"] if name in resource else snap["cpu_s"])
        wall_delta = wall - last_wall
        if name in resource and last_internal is not None:
            wall_delta = resource[name]["wall"] - last_internal
        chosen = [s for s in samples if last_wall <= s["wall_s"] <= wall] + [snap]
        peak = max(finite(s["rss_kib"]) for s in chosen)
        row = {"stage": name, "wall_s": finite(wall_delta),
               "cpu_s": finite(cpu - last_cpu), "sampled_peak_rss_kib": peak,
               "max_threads": max(s["threads"] for s in chosen),
               "cumulative_hwm_kib_at_end": snap["hwm_kib"],
               "cpu_method": "in-process getrusage" if name in resource else "external /proc ticks at marker arrival",
               "rss_method": "sampled current RSS lower bound; cumulative HWM is not a stage peak"}
        kernel_hwm = resource.get(name, {}).get("lifetime_hwm_kib", snap["hwm_kib"])
        row["kernel_stage_peak_rss_kib"] = kernel_hwm if kernel_hwm > last_kernel_hwm else None
        row["kernel_stage_peak_upper_bound_kib"] = kernel_hwm
        row["kernel_peak_note"] = "exact kernel stage high-water is known only when this interval establishes a new process high-water; proc RSS and kernel HWM accounting differ slightly"
        row["wall_method"] = "in-process cumulative clock difference" if name in resource and last_internal is not None else "external marker arrival"
        if name == "guest_exec":
            row["scope_note"] = "includes CLI preprocessing before prove_c3; first interval starts at process launch"
        row["average_parallelism"] = row["cpu_s"] / row["wall_s"] if row["wall_s"] else None
        rows.append(row)
        last_wall, last_cpu = wall, cpu
        last_internal = resource.get(name, {}).get("wall")
        last_kernel_hwm = kernel_hwm
    report = {"status": "UNKNOWN until native receipt completes", "source": meta["source"],
              "binary": meta["binary"], "scope": "unsafe-baseline diagnostics",
              "completed_prover_stages": rows,
              "next_stage": TOP[len(rows)] if len(rows) < len(TOP) else "CLI self-verification/output",
              "submark_warning": "VS and C3 use independent clocks; nested marks are not added to their enclosing coarse stage"}
    if samples:
        report["last_proc"] = samples[-1]
    if final:
        for key in ["elapsed_s", "cpu_s", "rss_kib_lifetime_peak"]:
            finite(final[key])
        report["outer_wait4"] = final
        report["post_prover_cli_s"] = finite(final["elapsed_s"] - last_wall)
        report["post_prover_cli_cpu_s"] = finite(final["cpu_s"] - last_cpu)
        report["sum_stage_cpu_plus_cli_minus_wait4_s"] = sum(r["cpu_s"] for r in rows) + report["post_prover_cli_cpu_s"] - final["cpu_s"]
        report["cpu_reconciles"] = abs(final["wait4_minus_last_proc_cpu_s"]) <= 0.1
        report["all_coarse_stages_have_in_process_counters"] = all(name in resource for name in TOP)
        # Current RSS in /proc includes some accounting distinctions from wait4;
        # retain both native values instead of rewriting either to make them fit.
        report["sampled_minus_wait4_peak_kib"] = final["sampled_peak_rss_kib"] - final["rss_kib_lifetime_peak"]
        report["status"] = "native receipt complete" if final["exit_code"] == 0 and labels == TOP and report["cpu_reconciles"] else "native receipt failed/incomplete"
        report["prover_coarse_wall_s"] = sum(r["wall_s"] for r in rows)
        if labels == TOP:
            by_stage = {row["stage"]: row for row in rows}
            total_cpu = sum(row["cpu_s"] for row in rows)
            groups = {"vs_plus_tape": ["prove_vs", "tape"], "early_plus_final_pcs": ["prepare_pcs", "pcs"]}
            report["group_costs"] = {}
            for group, stages in groups.items():
                wall = sum(by_stage[s]["wall_s"] for s in stages)
                cpu = sum(by_stage[s]["cpu_s"] for s in stages)
                report["group_costs"][group] = {"wall_s": wall, "cpu_s": cpu,
                    "wall_share": wall / report["prover_coarse_wall_s"], "cpu_share": cpu / total_cpu}
    return report


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("receipt", type=Path)
    a = ap.parse_args()
    report = analyze(a.receipt)
    print(json.dumps(report, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
