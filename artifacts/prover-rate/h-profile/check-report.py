#!/usr/bin/env python3
"""Known-good and degraded ruler fixtures. No prover changes or proof claims."""
import importlib.util
import json
from pathlib import Path
import tempfile

spec = importlib.util.spec_from_file_location("profile_report", Path(__file__).with_name("report.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

with tempfile.TemporaryDirectory() as td:
    d = Path(td)
    events = [{"line": f"[c3-timing] {label} 1.000 s", "wall_s": float(i),
               "snapshot": {"wall_s": float(i), "cpu_s": float(i), "rss_kib": 100+i, "threads": 2}}
              for i, label in enumerate(m.COARSE, 1)]
    samples = [e["snapshot"] for e in events]
    final = {"exit_code": 0, "elapsed_s": 33.0, "cpu_s": 33.0, "rss_kib_lifetime_peak": 132}

    def write(ev=events, sa=samples, fi=final):
        (d / "events.jsonl").write_text("".join(json.dumps(e)+"\n" for e in ev))
        (d / "samples.jsonl").write_text("".join(json.dumps(s)+"\n" for s in sa))
        if fi is not None:
            (d / "final.json").write_text(json.dumps(fi))
        else:
            (d / "final.json").unlink(missing_ok=True)

    write()
    reference = m.summarize(d)
    assert reference["status"] == "COMPLETE_DIAGNOSTIC"
    assert reference["wall_partition_s"] == reference["cpu_partition_s"] == 33.0
    assert max(r["sampled_rss_peak_kib_lower_bound"] for r in reference["rows"]) == 132
    print("GOOD: complete partition exactly matches lifetime CPU/wall")
    nested = {"line": "[c3-timing] vs:outer 98765.000 s", "wall_s": 3.5, "snapshot": samples[2]}
    write(ev=events[:3]+[nested]+events[3:])
    result = m.summarize(d)
    assert result["rows"] == reference["rows"]
    assert result["printed_timer_sum_s_DO_NOT_USE"] > 98000
    print("GOOD: overlapping nested timer cannot inflate stage totals")
    write(fi=None)
    assert m.summarize(d)["status"] == "UNKNOWN"
    print("DEGRADED: absent completion remains UNKNOWN")
    write(ev=events[:-1])
    assert m.summarize(d)["status"] == "UNKNOWN"
    print("DEGRADED: premature process exit remains UNKNOWN")
    write(sa=[])
    assert m.summarize(d)["status"] == "UNKNOWN"
    print("DEGRADED: absent samples remain UNKNOWN")
    for key in ["cpu_s", "elapsed_s"]:
        write(fi=dict(final, **{key: float("nan")}))
        try:
            m.summarize(d)
        except ValueError:
            print("DEGRADED: nonfinite", key, "rejected")
        else:
            raise AssertionError(f"NaN {key} passed")
    write(ev=events[:2]+events[3:])
    try:
        m.summarize(d)
    except ValueError:
        print("DEGRADED: missing interior stage rejected")
    else:
        raise AssertionError("missing interior stage passed")
print("PROFILE_RULER_CONTROLS_PASS")
