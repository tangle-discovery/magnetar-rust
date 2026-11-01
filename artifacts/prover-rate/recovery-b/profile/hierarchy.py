#!/usr/bin/env python3
"""Hierarchical arrival-window accounting of original native-j output as data.

Parents are inclusive. Siblings partition their parent, including residual tail.
Never sum a parent with its descendants. Printed internal deltas have separate
clocks, so use external event arrivals and independently sampled aggregate CPU.
"""
import argparse
import json
from pathlib import Path
import re
import account


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("run", type=Path)
    ap.add_argument("--source", required=True)
    ap.add_argument("--log", type=int, required=True)
    ap.add_argument("--model", type=Path, required=True)
    args = ap.parse_args()
    run = args.run
    meta = account.read_json(run / "native/meta.json")
    final = account.read_json(run / "native/final.json")
    events = account.read_lines(run / "native/events.jsonl")
    samples = account.read_lines(run / "native/samples.jsonl")
    trace = account.read_json(run / "trace.json")
    top = account.check(meta, final, events, samples, trace, args.source, args.log)
    models = {m["stage"]: m for m in account.read_json(args.model)["stage_models"]}
    observations = samples + [e["snapshot"] for e in events if e.get("snapshot")]
    marks = [(i, e, account.inherited.MARK.match(e["line"])) for i, e in enumerate(events)]
    boundaries = [(i, e) for i, e, m in marks if m and m[1] in account.STAGES]
    boundaries.append((len(events), dict(wall_s=final["elapsed_s"], snapshot=dict(cpu_s=final["cpu_s"]))))
    before = dict(wall_s=0, snapshot=dict(cpu_s=0))
    before_index = -1
    output = []

    def interval(label, left, right):
        wall = right["wall_s"] - left["wall_s"]
        cpu = right["snapshot"]["cpu_s"] - left["snapshot"]["cpu_s"]
        if wall <= 0 or cpu < 0:
            raise ValueError("nonpositive wall/decreasing CPU")
        points = [s for s in observations if left["wall_s"] <= s["wall_s"] <= right["wall_s"]]
        return dict(stage=label, inclusive=True, wall_s_arrival=wall, child_cpu_s_sampled=cpu,
                    busy_parallelism=cpu / wall,
                    stage_peak_rss_kib_lower_bound=max((s["rss_kib"] for s in points), default=None),
                    threads_present_max=max((s["threads"] for s in points), default=None),
                    exact_stage_peak_rss="UNKNOWN; sampled lower bound only")

    for stage, (end_index, end) in zip(top["stages"], boundaries):
        label = stage["stage"]
        parent = interval(label, before, end)
        parent["work_units_and_paper_construction_model"] = models[label]
        child_marks = [(i, e, m[1]) for i, e, m in marks
                       if before_index < i < end_index and m and m[1] not in account.STAGES]
        # Mark arrival boundaries, not global sums of printed C3/VS deltas.
        if child_marks:
            children = []
            left = before
            previous_index = before_index
            for index, marker, name in child_marks + [(end_index, end, "residual_tail")]:
                child = interval(name, left, marker)
                grand = [(i, e) for i, e, m in marks if previous_index < i < index
                         and e["line"].startswith("[mpcs-timing]")
                         and re.search(r"\s(?:[0-9]+\.[0-9]+\s+s|start)\s*$", e["line"])]
                if grand:
                    gleft = left
                    grandchildren = []
                    for _, e in grand:
                        grandchildren.append(interval(e["line"].strip(), gleft, e))
                        gleft = e
                    grandchildren.append(interval("residual_tail", gleft, marker))
                    child["children"] = grandchildren
                children.append(child)
                left, previous_index = marker, index
            parent["children"] = children
        output.append(parent)
        before, before_index = end, end_index
    print(json.dumps(dict(source=args.source, prover_sha256=meta["binary"]["sha256"],
        trace=trace, whole_wall_s=final["elapsed_s"], whole_cpu_s=final["cpu_s"],
        wait4_lifetime_peak_rss_kib=final["rss_kib_lifetime_peak"],
        scope="inclusive asynchronous marker windows, CPU ticks and sampled RSS lower bounds; no exact stage RSS, security or speedup claim",
        clock_resolution_s=1 / meta["tick_hz"], stage_models_scale="model ledger is e20 geometry; e12 receipt remains explicitly e12",
        stages=output), indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
