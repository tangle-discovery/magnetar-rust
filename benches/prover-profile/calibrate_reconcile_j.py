#!/usr/bin/env python3
"""Calibrate receipt accounting; synthetic data is never prover evidence."""
import copy
import json
import reconcile_j as m

meta = {"source": m.SOURCE, "binary": {"sha256": "1" * 64},
        "runner": {"sha256": "2" * 64},
        "inputs": [{"sha256": "3" * 64}, {"sha256": "4" * 64}]}
final = {"complete": True, "exit_code": 0, "elapsed_s": 18,
         "cpu_s": 36, "rss_kib_lifetime_peak": 1000}
trace = {"records": 1048576, "log_t": 20, "active_micro_rows": 732652,
         "halted_rows": 315924, "retired_rv64i": 732652}
samples = [{"wall_s": i / 2, "cpu_s": i, "rss_kib": 500, "threads": 4}
           for i in range(36)]
events = [{"wall_s": i, "line": f"[c3-timing] {k} 999.000 s",
           "snapshot": {"wall_s": i, "cpu_s": i * 2, "rss_kib": 500, "threads": 4}}
          for i, k in enumerate(m.STAGES, 1)]
events.append({"wall_s": 3.5, "line": "[c3-timing] vs:outer 9999.000 s",
               "snapshot": {"wall_s": 3.5, "cpu_s": 7, "rss_kib": 500, "threads": 4}})
events.sort(key=lambda x: x["wall_s"])
base = [meta, final, events, samples, trace]
result = m.reconcile(*base)
assert sum(x["wall_s_arrival"] for x in result["stages"]) == 18
assert sum(x["cpu_s_sampled"] for x in result["stages"]) == 36
rows = [{"case": "correct_arrival_accounting_with_separate_nested_clock",
         "outcome": "accepted; wall18 CPU36; printed deltas ignored"}]


def reject(name, mutate):
    data = copy.deepcopy(base)
    mutate(data)
    try:
        m.reconcile(*data)
    except (ValueError, KeyError, TypeError):
        rows.append({"case": name, "outcome": "rejected"})
        return
    raise AssertionError(name + " was accepted")


reject("stale_source", lambda d: d[0].update(source="0" * 40))
reject("missing_identity", lambda d: d[0]["binary"].update(sha256=""))
reject("missing_input", lambda d: d[0].update(inputs=[]))
reject("incomplete_native", lambda d: d[1].update(complete=False))
reject("failed_native", lambda d: d[1].update(exit_code=1))
reject("NaN_lifetime", lambda d: d[1].update(cpu_s=float("nan")))
reject("zero_wall", lambda d: d[1].update(elapsed_s=0))
reject("missing_stage", lambda d: d[2].pop(2))
reject("NaN_event", lambda d: d[2][0].update(wall_s=float("nan")))
reject("event_after_exit", lambda d: d[2][-1].update(wall_s=19))
reject("missing_cpu", lambda d: d[2][0]["snapshot"].pop("cpu_s"))
reject("negative_sample_RSS", lambda d: d[3][0].update(rss_kib=-1))
reject("tiny_padded_trace", lambda d: d[4].update(active_micro_rows=10, halted_rows=1048566))
reject("wrong_trace_size", lambda d: d[4].update(records=262144, log_t=18))
reject("unreconciled_occupancy", lambda d: d[4].update(halted_rows=1))
reject("missing_retirements", lambda d: d[4].update(retired_rv64i=0))
asynchronous = copy.deepcopy(base)
asynchronous[3][0]["rss_kib"] = 1001
assert m.reconcile(*asynchronous)["sampled_peak_minus_wait4_peak_kib"] == 1
rows.append({"case": "asynchronous_RSS_exceeds_kernel_peak",
             "outcome": "accepted with explicit metric discrepancy"})
output = {"scope": "synthetic accounting calibration; NOT native prover evidence",
          "rows": rows, "pass": len(rows), "fail": 0}
print(json.dumps(output, indent=2))
