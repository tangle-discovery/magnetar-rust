#!/usr/bin/env python3
"""Per-stage attribution tables from the verify ladder's attribution.csv.

scripts/verify-ladder.sh records every [c3-timing] and [mpcs-timing] mark of
one MAGNETAR_TIMING=1 verify with two in-process runs (run 1 = cold process,
run 2 = warm compute) as rows shape,point,run,order,mark,ms. This prints, per
shape and run, a Markdown table: one row per mark, one column per rung, and
the growth ratio between the smallest and largest rung, sorted by the largest
rung's milliseconds. Marks are deltas since the previous mark, so a stage's
row is the time of that stage; `total_inproc` is the verifier's own wall.

Usage: scripts/verify-ladder-attrib.py [benches/verify-scale/attribution.csv]
           [--shape S] [--run 1|2] [--top N] [--csv]
"""
import argparse, csv, sys
from collections import OrderedDict, defaultdict
from pathlib import Path

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv", nargs="?", default="benches/verify-scale/attribution.csv")
    ap.add_argument("--shape", default="")
    ap.add_argument("--run", type=int, default=0, help="1 cold, 2 warm; default both")
    ap.add_argument("--top", type=int, default=0, help="only the N biggest marks at the top rung")
    ap.add_argument("--csv", action="store_true", help="CSV instead of Markdown")
    a = ap.parse_args()
    rows = list(csv.DictReader(open(a.csv)))
    shapes = sorted({r["shape"] for r in rows})
    if a.shape:
        shapes = [s for s in shapes if s == a.shape]
    runs = [a.run] if a.run else [1, 2]
    for shape in shapes:
        for run in runs:
            sub = [r for r in rows if r["shape"] == shape and int(r["run"]) == run]
            if not sub:
                continue
            points = sorted({int(r["point"]) for r in sub})
            # the same mark label can repeat within a run (per-level marks);
            # key by (label, occurrence index) so every delta is kept
            table = OrderedDict()
            for k in points:
                seen = defaultdict(int)
                for r in sorted((r for r in sub if int(r["point"]) == k), key=lambda r: int(r["order"])):
                    lab = r["mark"]
                    key = lab if seen[lab] == 0 else f"{lab} #{seen[lab] + 1}"
                    seen[lab] += 1
                    table.setdefault(key, {})[k] = r["ms"]
            kmin, kmax = points[0], points[-1]
            def ms(v):
                try:
                    return float(v)
                except (TypeError, ValueError):
                    return None
            items = list(table.items())
            items.sort(key=lambda kv: -(ms(kv[1].get(kmax)) or 0.0))
            if a.top:
                items = items[: a.top]
            label = "cold process (run 1)" if run == 1 else "warm compute (run 2)"
            if a.csv:
                print("shape,run,mark," + ",".join(f"e{k}_ms" for k in points) + f",growth_e{kmin}_to_e{kmax}")
            else:
                print(f"\n### {shape}: {label}, ms per stage per rung\n")
                print("| mark | " + " | ".join(f"2^{k}" for k in points) + f" | e{kmin} to e{kmax} |")
                print("|---|" + "---:|" * len(points) + "---:|")
            for key, vals in items:
                lo, hi = ms(vals.get(kmin)), ms(vals.get(kmax))
                g = f"{hi / lo:.2f}x" if lo and hi is not None and lo > 0 else "-"
                cells = []
                for k in points:
                    v = vals.get(k)
                    cells.append("start" if v == "start" else (f"{float(v):.3f}" if v not in (None, "") else "-"))
                if a.csv:
                    print(f"{shape},{run},{key}," + ",".join(cells) + f",{g}")
                else:
                    print(f"| {key} | " + " | ".join(cells) + f" | {g} |")

if __name__ == "__main__":
    main()
