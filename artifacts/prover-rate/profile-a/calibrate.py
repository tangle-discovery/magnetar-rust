#!/usr/bin/env python3
"""Calibrate the receipt ruler on real native small-run output frozen as data."""
import argparse
import copy
import json
from pathlib import Path
import account


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("receipt", type=Path)
    ap.add_argument("--trace", type=Path, required=True)
    ap.add_argument("--source", required=True)
    ap.add_argument("--target-log", type=int, default=12)
    a = ap.parse_args()
    original = [account.read_json(a.receipt / "meta.json"), account.read_json(a.receipt / "final.json"),
                account.read_lines(a.receipt / "events.jsonl"), account.read_lines(a.receipt / "samples.jsonl"),
                account.read_json(a.trace)]
    good = account.check(*original, a.source, a.target_log)
    print(json.dumps({"case": "native_honest_complete", "status": "ACCEPTED", "target_log": good["target_log"]}))
    cases = []
    def probe(name, mutate):
        data = copy.deepcopy(original)
        mutate(data)
        try:
            account.check(*data, a.source, a.target_log)
        except (ValueError, KeyError, TypeError, OSError, IndexError) as e:
            print(json.dumps({"case": name, "status": "REJECTED", "reason": str(e)}))
            cases.append(name)
            return
        raise RuntimeError("degraded data accepted: " + name)
    for field in ("elapsed_s", "cpu_s", "cpu_user_s", "cpu_system_s", "rss_kib_lifetime_peak", "samples"):
        probe("missing_" + field, lambda d, k=field: d[1].pop(k))
        for label, value in [("blank", ""), ("NaN", float("nan")), ("null", None)]:
            probe(label + "_" + field, lambda d, k=field, v=value: d[1].__setitem__(k, v))
    probe("incomplete", lambda d: d[1].__setitem__("complete", False))
    probe("failed_child", lambda d: d[1].__setitem__("exit_code", 1))
    probe("no_samples", lambda d: d[3].clear())
    probe("no_events", lambda d: d[2].clear())
    probe("missing_stage", lambda d: d[2].__setitem__(slice(None), [e for e in d[2] if not e["line"].startswith("[c3-timing]          prepare_pcs") and not (account.inherited.MARK.match(e["line"]) and account.inherited.MARK.match(e["line"])[1] == "prepare_pcs")]))
    probe("sample_blank_cpu", lambda d: d[3][0].__setitem__("cpu_s", ""))
    probe("sample_nan_rss", lambda d: d[3][0].__setitem__("rss_kib", float("nan")))
    for field in ("wall_s", "cpu_s", "rss_kib", "threads"):
        probe("sample_missing_" + field, lambda d, k=field: d[3][0].pop(k))
        probe("sample_blank_" + field, lambda d, k=field: d[3][0].__setitem__(k, ""))
        probe("sample_nan_" + field, lambda d, k=field: d[3][0].__setitem__(k, float("nan")))
    probe("missing_event_wall", lambda d: d[2][0].pop("wall_s"))
    probe("incomplete_event_line", lambda d: d[2][-1].__setitem__("truncated_line", True))
    probe("wrong_source", lambda d: d[0].__setitem__("source", "0" * 40))
    probe("changed_binary_hash", lambda d: d[0]["binary"].__setitem__("sha256", "0" * 64))
    def short(d):
        t = d[4]
        t.update(active_micro_rows=200, retired_rv64i=200, first_halt_index=200,
                 halted_rows=t["records"] - 200, active_fraction=200 / t["records"])
    probe("short_padded_trace", short)
    def wrong_target(d):
        t = d[4]
        t.update(log_t=20, records=1 << 20, halted_rows=(1 << 20) - t["active_micro_rows"],
                 active_fraction=t["active_micro_rows"] / (1 << 20))
    probe("small_trace_relabelled_e20", wrong_target)
    # Delivered verdict strings have no authority: changing this field cannot
    # turn incomplete measurements into acceptance.
    def self_report(d):
        d[1].update(complete=False, status="DIAGNOSTIC_ACCOUNTING_COMPLETE", verdict="PASS")
    probe("self_reported_verdict_with_incomplete_data", self_report)
    print(json.dumps({"status": "CALIBRATION_PASS", "native_positive": 1, "degraded_rejected": len(cases)}))


if __name__ == "__main__":
    main()
