#!/usr/bin/env python3
"""Record geometry from native generic-sumcheck entries, not arithmetic counts."""
import argparse
import json
from pathlib import Path
import re

from importlib.machinery import SourceFileLoader
TOP = SourceFileLoader("report_j", str(Path(__file__).with_name("report-j.py"))).load_module().TOP
ap = argparse.ArgumentParser()
ap.add_argument("receipt", type=Path)
a = ap.parse_args()
events = [json.loads(x) for x in (a.receipt / "events.jsonl").read_text().splitlines()]
start = 0
data = {}
for end, event in enumerate(events):
    mark = re.match(r"\[c3-timing\]\s+(\S+)\s+", event["line"])
    if not mark or mark[1] not in TOP:
        continue
    counters = []
    for item in events[start:end + 1]:
        match = re.match(r"\[sc-rss\]\s+sc-enter vars=(\d+) prods=(\d+)", item["line"])
        if match:
            variables, products = map(int, match.groups())
            counters.append({"vars": variables, "products": products,
                             "logical_cube_terms": (1 << variables) * products})
    data[mark[1]] = {"native_sumcheck_entries": len(counters),
        "native_declared_sumcheck_shapes": counters,
        "logical_cube_product_terms_total": sum(x["logical_cube_terms"] for x in counters) if counters else None,
        "note": "entered generic-builder geometry, not executed field multiplications; null means custom kernels have no generic-builder marks"}
    start = end + 1
print(json.dumps(data, indent=2))
