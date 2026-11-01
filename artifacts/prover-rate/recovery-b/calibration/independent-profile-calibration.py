#!/usr/bin/env python3
"""Recompute the delivered small-run profile without importing its author code.

This checks attribution and data binding. It cannot certify soundness, stage
counter precision, a true 2^20 run, or a speedup.
"""
import argparse
import copy
import hashlib
import json
import math
import re
from pathlib import Path

STAGES = "guest_exec build_vs prepare_pcs prove_vs twist_regs twist_ram tape scan state shift store shout assemble pcs rom_open ram0_open serialize".split()


def finite(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("missing numeric measurement")
    if not math.isfinite(value) or value < 0:
        raise ValueError("nonfinite or negative measurement")
    return value


def check(packet, source, prover_hash):
    meta, final, trace = (packet[k] for k in ("meta", "final", "trace"))
    events, samples = packet["events"], packet["samples"]
    if meta["source"] != source or meta["binary"]["sha256"] != prover_hash:
        raise ValueError("frozen source/prover mismatch")
    for identity, observed in zip([meta["runner"], *meta["inputs"]], packet["input_bytes"]):
        data = bytes.fromhex(observed["hex"])
        if identity["path"] != observed["path"] or identity["bytes"] != len(data):
            raise ValueError("input path/length mismatch")
        if hashlib.sha256(data).hexdigest() != identity["sha256"]:
            raise ValueError("input bytes/hash mismatch")
    if len(packet["input_bytes"]) != 1 + len(meta["inputs"]) or len(meta["inputs"]) < 2:
        raise ValueError("input byte coverage mismatch")
    if final["complete"] is not True or type(final["exit_code"]) is not int or final["exit_code"] != 0:
        raise ValueError("native run incomplete or failed")
    elapsed, cpu, peak = (finite(final[k]) for k in ("elapsed_s", "cpu_s", "rss_kib_lifetime_peak"))
    if min(elapsed, cpu, peak) <= 0 or not math.isclose(cpu, finite(final["cpu_user_s"]) + finite(final["cpu_system_s"]), abs_tol=1e-8):
        raise ValueError("lifetime accounting mismatch")
    if len(samples) != final["samples"] or not samples or not events:
        raise ValueError("missing native samples/events")
    rows, active, halted, retired = (finite(trace[k]) for k in ("records", "active_micro_rows", "halted_rows", "retired_rv64i"))
    if rows != 2 ** trace["log_t"] or active + halted != rows or trace["first_halt_index"] != active:
        raise ValueError("trace geometry mismatch")
    if active <= rows / 2 or retired <= rows / 2 or not math.isclose(active / rows, trace["active_fraction"], abs_tol=1e-12):
        raise ValueError("short padded or inconsistent trace")
    if not re.fullmatch(r"(?:[0-9a-f]{2})+", trace["output"]):
        raise ValueError("missing trace output")
    snapshots = samples + [event["snapshot"] for event in events if event.get("snapshot")]
    for sample in snapshots:
        for name in ("wall_s", "cpu_s", "rss_kib", "threads"):
            finite(sample[name])
        if sample["wall_s"] > elapsed or sample["cpu_s"] > cpu + 1 / meta["tick_hz"]:
            raise ValueError("sample outside native lifetime")
    for left, right in zip(samples, samples[1:]):
        if left["wall_s"] > right["wall_s"] or left["cpu_s"] > right["cpu_s"]:
            raise ValueError("nonmonotone native samples")
    boundaries = []
    previous_event = 0
    for event in events:
        wall = finite(event["wall_s"])
        if not previous_event <= wall <= elapsed or event.get("truncated_line"):
            raise ValueError("bad event ordering/framing")
        previous_event = wall
        match = re.match(r"^\[c3-timing\]\s+(\S+)\s+", event["line"])
        if match and match[1] in STAGES:
            boundaries.append((match[1], wall, finite(event["snapshot"]["cpu_s"])))
    if [entry[0] for entry in boundaries] != STAGES:
        raise ValueError("stage set/order mismatch")
    previous = ("start", 0.0, 0.0)
    stages = []
    for current in boundaries + [("cli_tail_selfverify_io", elapsed, cpu)]:
        name, wall, used = current
        if wall <= previous[1] or used < previous[2]:
            raise ValueError("nonpositive stage duration or decreasing CPU")
        window = [sample for sample in snapshots if previous[1] <= sample["wall_s"] <= wall]
        if not window or max(sample["rss_kib"] for sample in window) <= 0:
            raise ValueError("stage RSS coverage absent")
        duration, work = wall - previous[1], used - previous[2]
        stages.append(dict(stage=name, wall_s_arrival=duration, cpu_s_sampled=work,
                           observed_cpu_parallelism=work / duration,
                           rss_kib_sampled_peak=max(sample["rss_kib"] for sample in window),
                           threads_max_observed=max(sample["threads"] for sample in window)))
        previous = current
    if not math.isclose(sum(row["wall_s_arrival"] for row in stages), elapsed, abs_tol=1e-10):
        raise ValueError("stage wall closure failed")
    if not math.isclose(sum(row["cpu_s_sampled"] for row in stages), cpu, abs_tol=1e-10):
        raise ValueError("stage CPU closure failed")
    if stages != packet["authored_account"]["stages"]:
        raise ValueError("independent stage attribution differs")
    return dict(target_log=trace["log_t"], wall_s=elapsed, child_cpu_s=cpu,
                lifetime_peak_rss_kib=peak, average_parallelism=cpu / elapsed,
                active_rows=active, retired_rv64i=retired, stage_count=len(stages),
                stages=stages,
                scope="small-run accounting reproduction; no 2^20 result, speedup, or soundness certificate")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("packet", type=Path)
    parser.add_argument("--source", required=True)
    parser.add_argument("--prover-hash", required=True)
    args = parser.parse_args()
    packet = json.loads(args.packet.read_text())
    result = check(packet, args.source, args.prover_hash)
    cases = {
        "incomplete": lambda p: p["final"].__setitem__("complete", False),
        "missing_cpu": lambda p: p["final"].pop("cpu_s"),
        "nan_cpu": lambda p: p["final"].__setitem__("cpu_s", float("nan")),
        "missing_samples": lambda p: p["samples"].clear(),
        "missing_events": lambda p: p["events"].clear(),
        "wrong_source": lambda p: p["meta"].__setitem__("source", "0" * 40),
        "changed_input": lambda p: p["input_bytes"][-1].__setitem__("hex", "ff" * 32),
        "short_padded": lambda p: p["trace"].__setitem__("retired_rv64i", 1),
        "forged_account_stage": lambda p: p["authored_account"]["stages"][0].__setitem__("wall_s_arrival", 0),
    }
    rejected = []
    for name, mutate in cases.items():
        altered = copy.deepcopy(packet)
        mutate(altered)
        try:
            check(altered, args.source, args.prover_hash)
        except (KeyError, TypeError, ValueError):
            rejected.append(name)
        else:
            raise RuntimeError("degraded packet accepted: " + name)
    result["degraded_packets_rejected"] = rejected
    print(json.dumps(result, indent=2, allow_nan=False))
    print("INDEPENDENT_PROFILE_CALIBRATION_PASS")


if __name__ == "__main__":
    main()
