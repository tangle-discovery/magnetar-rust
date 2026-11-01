#!/usr/bin/env python3
"""Strict native receipt accounting; no proof-security or performance verdicts.

Reuses native-j stage vocabulary and reconciles e20 with reconcile_j.py. This
wrapper additionally refuses empty samples, missing/blank/NaN data, bad trace
occupancy, and artifacts whose bytes differ from the frozen metadata. Smaller
native calibrations have their own explicit target_log; never relabel them e20.
"""
import argparse
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import re

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "Cargo.toml").is_file())
spec = importlib.util.spec_from_file_location("reconcile_j", ROOT / "benches/prover-profile/reconcile_j.py")
inherited = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inherited)
STAGES = inherited.STAGES


def numeric(value, positive=False, integer=False):
    inherited.number(value)
    if positive and value <= 0:
        raise ValueError("required positive measurement")
    if integer and (not isinstance(value, int) or isinstance(value, bool)):
        raise ValueError("required integer measurement")
    return value


def read_json(path):
    def invalid_constant(value):
        raise ValueError(f"invalid JSON numeric constant {value}")
    return json.loads(Path(path).read_bytes(), parse_constant=invalid_constant)


def read_lines(path):
    data = Path(path).read_bytes()
    if not data or not data.endswith(b"\n"):
        raise ValueError("empty or incomplete JSONL file")
    return [json.loads(line, parse_constant=lambda v: (_ for _ in ()).throw(ValueError(v))) for line in data.splitlines()]


def check(meta, final, events, samples, trace, expected_source, target_log, identities=True):
    if meta["source"] != expected_source or not re.fullmatch(r"[a-f0-9]{40}", expected_source):
        raise ValueError("source identity mismatch")
    if not samples or not events:
        raise ValueError("missing samples or events")
    if final.get("complete") is not True or type(final["exit_code"]) is not int or final["exit_code"] != 0:
        raise ValueError("incomplete or failed native child")
    elapsed = numeric(final["elapsed_s"], positive=True)
    cpu = numeric(final["cpu_s"], positive=True)
    peak = numeric(final["rss_kib_lifetime_peak"], positive=True, integer=True)
    user = numeric(final["cpu_user_s"])
    system = numeric(final["cpu_system_s"])
    if not math.isclose(cpu, user + system, rel_tol=1e-10, abs_tol=1e-7):
        raise ValueError("child user/system CPU does not reconcile")
    if len(samples) != numeric(final["samples"], positive=True, integer=True):
        raise ValueError("sample count mismatch")
    numeric(meta["tick_hz"], positive=True, integer=True)
    numeric(meta["sample_period_s"], positive=True)
    for item in [meta["binary"], meta["runner"], *meta["inputs"]]:
        if not re.fullmatch(r"[a-f0-9]{64}", item["sha256"]):
            raise ValueError("missing SHA256 identity")
        numeric(item["bytes"], positive=True, integer=True)
        if identities:
            contents = Path(item["path"]).read_bytes()
            if len(contents) != item["bytes"] or hashlib.sha256(contents).hexdigest() != item["sha256"]:
                raise ValueError("artifact bytes changed: " + item["path"])
    if len(meta["inputs"]) < 2 or not meta["argv"] or meta["argv"][0] != meta["binary"]["path"]:
        raise ValueError("missing argv/program/seed identity")
    rows = numeric(trace["records"], positive=True, integer=True)
    active = numeric(trace["active_micro_rows"], positive=True, integer=True)
    halted = numeric(trace["halted_rows"], integer=True)
    retired = numeric(trace["retired_rv64i"], positive=True, integer=True)
    if type(trace["log_t"]) is not int or trace["log_t"] != target_log or rows != 1 << target_log:
        raise ValueError("wrong target trace bucket")
    if active <= rows / 2 or retired <= rows / 2:
        raise ValueError("short padded trace, not a true target-bucket workload")
    if active > rows or active + halted != rows or trace["first_halt_index"] != active:
        raise ValueError("trace occupancy does not reconcile")
    if not math.isclose(numeric(trace["active_fraction"]), active / rows, rel_tol=1e-12):
        raise ValueError("active fraction mismatch")
    if not re.fullmatch(r"(?:[a-f0-9]{2})+", trace["output"]):
        raise ValueError("missing output bytes")
    all_samples = list(samples)
    for event in events:
        if event.get("truncated_line") or not isinstance(event["line"], str):
            raise ValueError("incomplete event line")
        if event.get("snapshot"):
            all_samples.append(event["snapshot"])
    for sample in all_samples:
        for key in ("wall_s", "cpu_s", "rss_kib", "threads"):
            numeric(sample[key], integer=key in ("rss_kib", "threads"))
        if sample["wall_s"] > elapsed or sample["cpu_s"] > cpu + 1.0 / meta["tick_hz"]:
            raise ValueError("sample exceeds child lifetime")
    last_wall = last_cpu = 0
    for sample in samples:
        if sample["wall_s"] < last_wall or sample["cpu_s"] < last_cpu:
            raise ValueError("nonmonotone samples")
        last_wall, last_cpu = sample["wall_s"], sample["cpu_s"]
    boundaries = []
    last_wall = 0
    for event in events:
        wall = numeric(event["wall_s"])
        if not last_wall <= wall <= elapsed:
            raise ValueError("nonmonotone event clock")
        last_wall = wall
        match = inherited.MARK.match(event["line"])
        if match and match[1] in STAGES:
            boundaries.append((match[1], wall, numeric(event["snapshot"]["cpu_s"])))
    if [s[0] for s in boundaries] != STAGES:
        raise ValueError("missing/repeated/out-of-order stage boundaries")
    result = []
    pw = pc = 0
    for label, wall, stage_cpu in boundaries + [("cli_tail_selfverify_io", elapsed, cpu)]:
        if wall <= pw or stage_cpu < pc:
            raise ValueError("nonpositive stage window or decreasing CPU")
        window = [s for s in all_samples if pw <= s["wall_s"] <= wall]
        if not window or max(s["rss_kib"] for s in window) == 0:
            raise ValueError("missing stage RSS samples")
        result.append({"stage": label, "wall_s_arrival": wall - pw,
                       "cpu_s_sampled": stage_cpu - pc,
                       "observed_cpu_parallelism": (stage_cpu - pc) / (wall - pw),
                       "rss_kib_sampled_peak": max(s["rss_kib"] for s in window),
                       "threads_max_observed": max(s["threads"] for s in window)})
        pw, pc = wall, stage_cpu
    if target_log == 20:
        other = inherited.reconcile(meta, final, events, samples, trace, expected_source)
        if other["stages"] != result:
            raise ValueError("independent inherited accounting disagrees")
    return {"status": "DIAGNOSTIC_ACCOUNTING_COMPLETE", "target_log": target_log,
            "security_bits_established": 0, "meta_source": expected_source,
            "binary_sha256": meta["binary"]["sha256"], "trace": trace,
            "elapsed_s": elapsed, "child_cpu_s_wait4": cpu,
            "lifetime_peak_rss_kib_wait4": peak, "average_parallelism": cpu / elapsed,
            "stage_rss": "sampled current RSS; lower bounds; asynchronous counters",
            "stage_cpu": "process-wide thread CPU ticks; 10ms resolution on this host",
            "stage_wall": "external marker arrivals; pipe/scheduling uncertainty; nested clocks excluded",
            "stages": result}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("receipt", type=Path)
    ap.add_argument("--trace", required=True, type=Path)
    ap.add_argument("--source", required=True)
    ap.add_argument("--target-log", type=int, default=20)
    a = ap.parse_args()
    try:
        result = check(read_json(a.receipt / "meta.json"), read_json(a.receipt / "final.json"),
                       read_lines(a.receipt / "events.jsonl"), read_lines(a.receipt / "samples.jsonl"),
                       read_json(a.trace), a.source, a.target_log)
    except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
        print(json.dumps({"status": "UNKNOWN", "reason": str(error)}, allow_nan=False))
        return 2
    print(json.dumps(result, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
