#!/usr/bin/env python3
"""Independent accounting of native-j receipts, never a soundness verdict.

Use arrival times, not sums of printed deltas: C3 and Spartan have distinct
clocks. Stage CPU is sampled; RSS values are asynchronous proc observations.
wait4 supplies kernel-reported lifetime CPU and peak RSS. Incomplete receipts
exit 2. Proc RSS and kernel peak counters need not agree exactly.
"""
import argparse
import json
import math
from pathlib import Path
import re
import sys

SOURCE = "9d14b0f33acc65b8ab4d87ec9168eb95f94e58ed"
STAGES = ("guest_exec build_vs prepare_pcs prove_vs twist_regs twist_ram tape "
          "scan state shift store shout assemble pcs rom_open ram0_open serialize").split()
PROTOCOL_STAGES = {
    'terminal-v4': STAGES,
    'totalpcs-v5': STAGES[:13] + ['pcs_total', 'serialize'],
}
MARK = re.compile(r"^\[c3-timing\]\s+(\S+)\s+")


def number(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("missing numeric observation")
    if not math.isfinite(value) or value < 0:
        raise ValueError("nonfinite or negative observation")
    return value


def read_json(path):
    return json.loads(path.read_text())


def reconcile(meta, final, events, samples, trace, expected_source=SOURCE, expected_log_t=20,
              protocol='terminal-v4'):
    if protocol not in PROTOCOL_STAGES:
        raise ValueError('unsupported protocol stage sequence')
    stages = PROTOCOL_STAGES[protocol]
    if meta["source"] != expected_source:
        raise ValueError("source differs from requested baseline")
    for item in [meta["binary"], meta["runner"], *meta["inputs"]]:
        if not re.fullmatch(r"[0-9a-f]{64}", item["sha256"]):
            raise ValueError("missing artifact identity")
    if len(meta["inputs"]) < 2:
        raise ValueError("program/input identities missing")
    if final.get("complete") is not True or final["exit_code"] != 0:
        raise ValueError("native child did not complete successfully")
    elapsed, cpu = number(final["elapsed_s"]), number(final["cpu_s"])
    lifetime_peak = number(final["rss_kib_lifetime_peak"])
    if elapsed == 0 or cpu == 0 or lifetime_peak == 0:
        raise ValueError("empty lifetime receipt")
    rows, active = number(trace["records"]), number(trace["active_micro_rows"])
    if expected_log_t not in (16, 20):
        raise ValueError("unsupported diagnostic bucket")
    if rows != 1 << expected_log_t or trace["log_t"] != expected_log_t or active <= rows / 2:
        raise ValueError(f"not an active trace in the target 2^{expected_log_t} bucket")
    if active + number(trace["halted_rows"]) != rows:
        raise ValueError("trace occupancy does not reconcile")
    if number(trace["retired_rv64i"]) == 0:
        raise ValueError("retired instruction receipt missing")
    boundaries = []
    previous = 0
    for event in events:
        wall = number(event["wall_s"])
        if wall < previous or wall > elapsed:
            raise ValueError("event clock outside lifetime or out of order")
        previous = wall
        match = MARK.match(event["line"])
        if match and match[1] in stages:
            snapshot = event["snapshot"]
            boundaries.append((match[1], wall, number(snapshot["cpu_s"])))
    if [x[0] for x in boundaries] != stages:
        raise ValueError("missing, repeated, or out-of-order top-level stage")
    all_samples = samples + [x["snapshot"] for x in events if x.get("snapshot")]
    for sample in all_samples:
        for key in ("wall_s", "cpu_s", "rss_kib", "threads"):
            number(sample[key])
        if sample["wall_s"] > elapsed:
            raise ValueError("sample exceeds wait4 lifetime")
    output = []
    previous_wall, previous_cpu = 0, 0
    for label, wall, current_cpu in boundaries + [("cli_tail_selfverify_io", elapsed, cpu)]:
        if current_cpu < previous_cpu:
            raise ValueError("sampled CPU decreases")
        window = [s for s in all_samples if previous_wall <= s["wall_s"] <= wall]
        if not window:
            raise ValueError("stage has no observations")
        delta_wall, delta_cpu = wall - previous_wall, current_cpu - previous_cpu
        output.append({"stage": label, "wall_s_arrival": delta_wall,
                       "cpu_s_sampled": delta_cpu,
                       "observed_cpu_parallelism": delta_cpu / delta_wall if delta_wall else None,
                       "rss_kib_sampled_peak": max(s["rss_kib"] for s in window),
                       "threads_max_observed": max(s["threads"] for s in window)})
        previous_wall, previous_cpu = wall, current_cpu
    return {"status": "ACCOUNTING_COMPLETE", "schema": "profile-arrival-accounting-v2",
            "scope": "unsafe-baseline diagnostics only",
            "full_system_security": "UNESTABLISHED", "source": meta["source"],
            "protocol": protocol,
            "binary_sha256": meta["binary"]["sha256"], "trace": trace,
            "wall_s_lifetime": elapsed, "cpu_s_wait4": cpu,
            "rss_kib_lifetime_peak_wait4": lifetime_peak,
            "observed_cpu_parallelism_lifetime": cpu / elapsed,
            "stage_peak_rss_exact": "UNKNOWN; asynchronous proc snapshots only",
            "sampled_peak_minus_wait4_peak_kib": max(s["rss_kib"] for s in all_samples) - lifetime_peak,
            "rss_accounting_source": "https://docs.kernel.org/filesystems/proc.html",
            "identity_verification": "metadata declarations only; exact source/input/binary bytes require separate verification",
            "work_unit_counts": "trace geometry only; operation counts require source/probe evidence",
            "arrival_boundary_uncertainty": "pipe/scheduler delay; see raw events and samples",
            "stages": output}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--trace", required=True, type=Path)
    parser.add_argument("--source", default=SOURCE)
    parser.add_argument("--protocol", choices=PROTOCOL_STAGES, default='terminal-v4')
    parser.add_argument("--log-t", type=int, choices=[16, 20], default=20,
                        help="explicit diagnostic bucket; paper-scale default remains20")
    args = parser.parse_args()
    try:
        result = reconcile(read_json(args.receipt / "meta.json"),
                           read_json(args.receipt / "final.json"),
                           [json.loads(x) for x in (args.receipt / "events.jsonl").read_text().splitlines()],
                           [json.loads(x) for x in (args.receipt / "samples.jsonl").read_text().splitlines()],
                           read_json(args.trace), args.source, args.log_t, args.protocol)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(json.dumps({"status": "UNKNOWN", "reason": str(error)}))
        return 2
    print(json.dumps(result, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
