#!/usr/bin/env python3
"""scale-project.py — honest extrapolation for the paper-scale sweep.

Reads benches/<tag>/summary.csv + stages.csv, takes the two largest COMPLETED
(ok + verified) points of each guest, and projects the next power-of-two
point per stage (stage_next = stage_prev * (t_b/t_a)^(dk/step)) and for the
whole-process wall and peak RSS (same geometric growth). Prints the decision
rule outcome: if the projected next point exceeds 2 h wall or 16 GiB RSS,
the sweep should record the projection and stop (the harness owner applies
the rule; this script only states the numbers and the basis).

Usage: scale-project.py benches/<tag>
"""
import csv
import os
import re
import sys

WALL_LIMIT_S = 2 * 3600
RSS_LIMIT_KIB = 16 * 1024 * 1024


def load(outdir):
    rows = list(csv.DictReader(open(os.path.join(outdir, "summary.csv"))))
    stages = {}
    sp = os.path.join(outdir, "stages.csv")
    if os.path.exists(sp):
        for r in csv.DictReader(open(sp)):
            key = (r["guest"], int(r["point_log2_t"]))
            stages.setdefault(key, {})[r["stage"]] = float(r["seconds"])
    return rows, stages


def project(vals):
    """vals: list of (log2T, seconds) sorted; geometric last-step projection."""
    if len(vals) < 2:
        return None
    (k1, t1), (k0, t0) = vals[-1], vals[-2]
    if k1 <= k0 or t1 <= 0 or t0 <= 0:
        return None
    per_step = (t1 / t0) ** (1.0 / (k1 - k0))
    return k1 + 1, t1 * per_step, per_step


def main():
    outdir = sys.argv[1]
    rows, stages = load(outdir)
    # rows carry 'outcome' == 'ok' for completed points
    by_guest = {}
    for r in rows:
        if r.get("outcome") != "ok":
            continue
        g = r["guest"]
        by_guest.setdefault(g, []).append(
            (int(r["point_log2_t"]), float(r["prove_ms"]) / 1e3,
             int(r["prove_peak_rss_kib"]), int(r["retired"]))
        )
    for g, pts in sorted(by_guest.items()):
        pts.sort()
        print(f"== {g}: completed points " + ", ".join(f"2^{k}={t:.1f}s rss={r/1048576:.2f}GiB" for k, t, r, _ in pts))
        w = project([(k, t) for k, t, _, _ in pts])
        m = project([(k, r) for k, _, r, _ in pts])
        if w:
            nk, nt, per = w
            verdict = []
            if nt > WALL_LIMIT_S:
                verdict.append(f"WALL {nt/3600:.1f}h > 2h")
            if m and m[1] > RSS_LIMIT_KIB:
                verdict.append(f"RSS {m[1]/1048576/1024:.1f}GiB > 16GiB")
            rule = "STOP: record projection, run nothing larger" if verdict else "GO: next point within limits"
            print(f"   projection 2^{nk}: wall {nt/60:.1f} min, per-doubling x{per:.2f}; "
                  + (f"rss {m[1]/1048576/1024:.1f} GiB (x{m[2]:.2f}/doubling)" if m else "rss n/a")
                  + f" -> {rule}")
        # per-stage growth between the two largest points
        if len(pts) >= 2:
            k1 = pts[-1][0]
            k0 = pts[-2][0]
            s1, s0 = stages.get((g, k1), {}), stages.get((g, k0), {})
            common = sorted(set(s1) & set(s0))
            if common:
                print(f"   per-stage 2^{k0} -> 2^{k1} (growth x per doubling, projected 2^{k1+1}):")
                proj_total = 0.0
                whales = []
                for st in common:
                    if s0[st] <= 0.01:
                        continue
                    ratio = s1[st] / s0[st]
                    per = ratio ** (1.0 / (k1 - k0))
                    p_next = s1[st] * per
                    proj_total += p_next
                    whales.append((s1[st], st, per, p_next))
                whales.sort(reverse=True)
                for cur, st, per, pn in whales[:10]:
                    print(f"     {st:<18} {cur:8.2f}s  x{per:.2f}/dbl -> {pn:8.1f}s")
                print(f"     (sum of projected stages 2^{k1+1}: {proj_total/60:.1f} min)")
    # failures/partial rows for the record
    for r in rows:
        if r.get("outcome") not in (None, "ok"):
            print(f"!! partial: {r['guest']} 2^{r['point_log2_t']}: {r['outcome']} "
                  f"wall {int(r['prove_ms'])/1e3:.1f}s rss {int(r['prove_peak_rss_kib'])/1048576:.2f}GiB")


if __name__ == "__main__":
    main()
