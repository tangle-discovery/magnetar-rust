#!/usr/bin/env python3
"""Partition externally observed coarse boundaries; nested marks are detail only.

Usage: python3 artifacts/prover-rate/h-profile/report.py DIR --out OUTPUT.json
Incomplete input produces UNKNOWN, never a completed profile verdict.
"""
import argparse
import bisect
import json
import math
from pathlib import Path
import re

COARSE = (
    "guest_exec build_vs prepare_pcs prove_vs twist_regs twist_ram tape scan "
    "state shift store shout assemble pcs rom_open ram0_open serialize "
    "v_parse v_verify_vs v_twist_regs v_twist_ram v_tape v_scan v_state "
    "v_shift v_store v_shout v_assemble v_pcs_decode v_pcs v_rom_open v_ram0_open"
).split()
MARK = re.compile(r"^\[c3-timing\]\s+(\S+)\s+(start|[\d.]+)")


def lines(path):
    if not path.exists():
        return []
    result = []
    for line in path.read_text().splitlines():
        try:
            result.append(json.loads(line))
        except json.JSONDecodeError:
            # The running sampler may have a partial final write.
            if line != path.read_text().splitlines()[-1]:
                raise
    return result


def summarize(directory):
    d = Path(directory)
    events, samples = lines(d / "events.jsonl"), lines(d / "samples.jsonl")
    final = json.loads((d / "final.json").read_text()) if (d / "final.json").exists() else None
    def finite_record(record):
        for key in ("wall_s", "cpu_s", "rss_kib", "threads", "elapsed_s", "cpu_user_s", "cpu_system_s", "rss_kib_lifetime_peak"):
            if key in record and (isinstance(record[key], bool) or
                                  not isinstance(record[key], (int, float)) or
                                  not math.isfinite(record[key]) or record[key] < 0):
                raise ValueError(f"invalid measurement {key}")
    for record in events + samples + ([final] if final else []):
        finite_record(record)
        if record.get("snapshot"):
            finite_record(record["snapshot"])
    boundaries, nested = [], []
    for event in events:
        m = MARK.match(event["line"])
        if not m:
            continue
        record = dict(event, label=m[1], printed_duration_s=None if m[2] == "start" else float(m[2]))
        (boundaries if m[1] in COARSE else nested).append(record)
    names = [b["label"] for b in boundaries]
    if names != COARSE[:len(names)]:
        raise ValueError(f"coarse markers missing, duplicated, or reordered: {names}")
    if any(a["wall_s"] > b["wall_s"] for a, b in zip(samples, samples[1:])):
        raise ValueError("nonmonotonic samples")
    times = [s["wall_s"] for s in samples]

    def snapshot(boundary):
        if boundary.get("snapshot") is not None:
            return boundary["snapshot"], "event"
        i = bisect.bisect_right(times, boundary["wall_s"]) - 1
        return (samples[i], "prior sample") if i >= 0 else (None, "UNKNOWN")

    previous = {"label": "process_start", "wall_s": 0.0,
                "snapshot": {"cpu_s": 0.0, "rss_kib": 0, "threads": 1}}
    rows = []
    endpoints = list(boundaries)
    if final:
        endpoints.append({"label": "process_tail", "wall_s": final["elapsed_s"],
                          "snapshot": {"cpu_s": final["cpu_s"], "rss_kib": 0, "threads": 0}})
    for boundary in endpoints:
        left, left_kind = snapshot(previous)
        right, right_kind = snapshot(boundary)
        lo, hi = previous["wall_s"], boundary["wall_s"]
        selected = samples[bisect.bisect_left(times, lo):bisect.bisect_right(times, hi)]
        peaks = selected + [s for s in (left, right) if s]
        wall = hi - lo
        cpu = right["cpu_s"] - left["cpu_s"] if left and right else None
        if cpu is not None and cpu < -0.021:
            raise ValueError("nonmonotonic CPU counters")
        rows.append({"stage": boundary["label"], "start_wall_s": lo, "end_wall_s": hi,
                     "wall_s": wall, "cpu_s": cpu,
                     "cpu_per_wall": cpu / wall if cpu is not None and wall > 0 else None,
                     "sampled_rss_peak_kib_lower_bound": max((s["rss_kib"] for s in peaks), default=None),
                     "max_sampled_threads": max((s["threads"] for s in peaks), default=None),
                     "sample_count": len(selected), "cpu_boundary_sources": [left_kind, right_kind],
                     "phase": "prefix" if boundary["label"] == "guest_exec" else
                              "self_verify" if boundary["label"].startswith("v_") else
                              "tail" if boundary["label"] == "process_tail" else "proof_generation"})
        previous = boundary
    complete = bool(final and final["exit_code"] == 0 and names == COARSE and samples and
                    all(row["cpu_s"] is not None for row in rows))
    partial = None
    if not complete and samples:
        last = samples[-1]
        first, _ = snapshot(previous)
        partial = {"after": previous["label"], "observed_until_wall_s": last["wall_s"],
                   "wall_s_lower_bound": max(0, last["wall_s"] - previous["wall_s"]),
                   "cpu_s_lower_bound": max(0, last["cpu_s"] - first["cpu_s"]) if first else None,
                   "remaining_stages": COARSE[len(names):]}
    return {"status": "COMPLETE_DIAGNOSTIC" if complete else "UNKNOWN",
            "method": "external arrival intervals; process CPU ticks; sampled current RSS lower bounds",
            "resolution": "20ms nominal samples, 10ms CPU ticks; scheduling/pipe delays unbounded",
            "nested_policy": "never add independent VS/shift/mpcs timers to coarse intervals; PCS shared-timer submarks remain within coarse boundary intervals",
            "rows": rows, "partial": partial, "final": final,
            "coarse_marker_count": len(names), "expected_marker_count": len(COARSE),
            "nested_marker_count": len(nested), "samples": len(samples),
            "wall_partition_s": sum(row["wall_s"] for row in rows),
            "cpu_partition_s": sum(row["cpu_s"] for row in rows) if all(row["cpu_s"] is not None for row in rows) else None,
            "printed_timer_sum_s_DO_NOT_USE": sum(b["printed_duration_s"] or 0 for b in boundaries + nested)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("directory")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    result = summarize(a.directory)
    Path(a.out).write_text(json.dumps(result, indent=2) + "\n")
    print(result["status"], "coarse", result["coarse_marker_count"], "/", result["expected_marker_count"])


if __name__ == "__main__":
    main()
