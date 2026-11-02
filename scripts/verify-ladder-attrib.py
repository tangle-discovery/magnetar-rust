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
    ap.add_argument("--warm-stat", choices=["min", "median"], default="min",
                    help="warm = this statistic of each mark over runs 2..N (default min: the least-contended observation on a shared host)")
    ap.add_argument("--top", type=int, default=0, help="only the N biggest marks at the top rung")
    ap.add_argument("--csv", action="store_true", help="CSV instead of Markdown")
    a = ap.parse_args()
    rows = list(csv.DictReader(open(a.csv)))
    shapes = sorted({r["shape"] for r in rows})
    if a.shape:
        shapes = [s for s in shapes if s == a.shape]
    runs = [a.run] if a.run else [1, 2]

    def stat(vals):
        nums = []
        for v in vals:
            try:
                nums.append(float(v))
            except (TypeError, ValueError):
                pass
        if not nums:
            return vals[0] if vals else None
        nums.sort()
        return f"{nums[0]:.3f}" if a.warm_stat == "min" else f"{nums[len(nums) // 2]:.3f}"

    for shape in shapes:
        for run in runs:
            # run 1 is the cold process; "run 2" stands for the warm runs 2..N
            # combined by --warm-stat per mark
            if run == 1:
                sub = [r for r in rows if r["shape"] == shape and int(r["run"]) == 1]
            else:
                sub = [r for r in rows if r["shape"] == shape and int(r["run"]) >= 2]
            if not sub:
                continue
            points = sorted({int(r["point"]) for r in sub})
            # the same mark label can repeat within a run (per-level marks);
            # key by (label, occurrence index) so every delta is kept
            table = OrderedDict()
            for k in points:
                per_run = defaultdict(dict)
                for rr in sorted({int(r["run"]) for r in sub if int(r["point"]) == k}):
                    seen = defaultdict(int)
                    for r in sorted((r for r in sub if int(r["point"]) == k and int(r["run"]) == rr), key=lambda r: int(r["order"])):
                        lab = r["mark"]
                        key = lab if seen[lab] == 0 else f"{lab} #{seen[lab] + 1}"
                        seen[lab] += 1
                        per_run[key][rr] = r["ms"]
                for key, by_run in per_run.items():
                    vals = [by_run[rr] for rr in sorted(by_run)]
                    # the first warm run's first mpcs mark is a clock "start"
                    # (the mark clock resets after run 1): drop such entries
                    vals = [v for v in vals if v != "start"] or vals
                    table.setdefault(key, {})[k] = stat(vals)
            kmin, kmax = points[0], points[-1]
            def ms(v):
                try:
                    return float(v)
                except (TypeError, ValueError):
                    return None
            # *:enter marks only anchor a clock (their delta spans the gap
            # from the previous run): never a stage cost
            items = [(k, v) for k, v in table.items() if not k.split(" ")[0].endswith(":enter") and k.split(" ")[0] != "v_enter"]
            items.sort(key=lambda kv: -(ms(kv[1].get(kmax)) or 0.0))
            if a.top:
                items = items[: a.top]
            label = "cold process (run 1)" if run == 1 else f"warm compute ({a.warm_stat} over in-process runs 2..N)"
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
