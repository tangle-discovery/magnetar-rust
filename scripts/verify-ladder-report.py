#!/usr/bin/env python3
"""Render the verify ladder's CSVs as the Markdown tables of its results page.

Reads <dir>/ladder.csv, probes.csv, HOST.txt and <shape>/growth.txt written by
scripts/verify-ladder.sh, plus each rung's proof.bin (in the rung directory or
under $LADDER_BIG_PROOFS) for the per-section byte table. With --before DIR the
same files of an earlier pass add "before" columns, so a cut's page shows both.

Usage: scripts/verify-ladder-report.py [--dir benches/verify-scale] [--before DIR]
           [--big target/verify-ladder-proofs] [--attrib-top 24]
"""
import argparse, csv, os, struct, subprocess, sys
from collections import OrderedDict
from pathlib import Path

SECTIONS = ['requested_cycles', 'VS', 'registers', 'RAM', 'tape', 'scan',
            'state', 'shift', 'store', 'Shout', 'Mosaic']

def read_rows(d):
    p = Path(d) / "ladder.csv"
    return list(csv.DictReader(open(p))) if p.exists() else []

def key(r):
    return (r["shape"], int(r["point"]))

def fmt_ms(v):
    try:
        return f"{float(v):.1f} ms"
    except (TypeError, ValueError):
        return "-"

def sections(path):
    raw = Path(path).read_bytes()
    if raw[:4] != b"MAGP":
        return None
    pos, out, i = 16, OrderedDict(), 0
    while pos + 4 <= len(raw):
        (length,) = struct.unpack_from("<I", raw, pos)
        pos += 4
        name = SECTIONS[i] if i < len(SECTIONS) else f"section{i}"
        out[name] = length
        pos += length
        i += 1
    out["whole proof"] = len(raw)
    return out

def find_proof(d, big, shape, k):
    for c in (Path(d) / shape / f"e{k}" / "proof.bin", Path(big) / shape / f"e{k}" / "proof.bin"):
        if c.exists():
            return c
    return None

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="benches/verify-scale")
    ap.add_argument("--before", default="")
    ap.add_argument("--big", default=os.environ.get("LADDER_BIG_PROOFS", "target/verify-ladder-proofs"))
    ap.add_argument("--attrib-top", type=int, default=24)
    a = ap.parse_args()
    rows = read_rows(a.dir)
    before = {key(r): r for r in read_rows(a.before)} if a.before else {}
    rows.sort(key=lambda r: (int(r["point"]), r["shape"]))
    shapes = sorted({r["shape"] for r in rows})

    print("## Ladder\n")
    print("| request | shape | cycles | cold process | warm median | honest | probes |")
    print("|---|---|---:|---:|---:|---|---|")
    for r in rows:
        k = int(r["point"])
        print(f"| 2^{k} | {r['shape']} | {1 << k:,} | {fmt_ms(r['verify_cold_ms'])} cold | {fmt_ms(r['verify_warm_med_ms'])} warm median | {r['honest']} | {r['probes_rejected']} probes REJECT |")
    print()
    print("| request | shape | retired | cold process | cold CPU | warm process median | in-process cold | in-process warm median | in-process warm min | host pressure |" + (" cold before | in-process min before |" if before else ""))
    print("|---|---|---:|---:|---:|---:|---:|---:|---:|---|" + ("---:|---:|" if before else ""))
    for r in rows:
        k = int(r["point"])
        b = before.get(key(r))
        extra = ""
        if before:
            extra = f" {fmt_ms(b['verify_cold_ms']) if b else '-'} | {fmt_ms(b.get('verify_repeat_min_ms', b.get('verify_repeat_med_ms'))) if b else '-'} |"
        print(f"| 2^{k} | {r['shape']} | {int(r['retired']):,} | {fmt_ms(r['verify_cold_ms'])} | {r['verify_cold_cpu_ms']} ms | {fmt_ms(r['verify_warm_med_ms'])} | {fmt_ms(r['verify_cold_inproc_ms'])} | {fmt_ms(r['verify_repeat_med_ms'])} | {fmt_ms(r.get('verify_repeat_min_ms', ''))} | {r['psi_some_avg10']} |" + extra)
    print()
    for s in shapes:
        g = Path(a.dir) / s / "growth.txt"
        if g.exists():
            for line in g.read_text().splitlines():
                print(f"    {line}")
    print()

    print("## Proof bytes per rung\n")
    pts = sorted({int(r["point"]) for r in rows})
    for s in shapes:
        secs = OrderedDict()
        for k in pts:
            p = find_proof(a.dir, a.big, s, k)
            if p:
                secs[k] = sections(p)
        if not secs:
            continue
        ks = list(secs)
        print(f"**{s}**\n")
        print("| section | " + " | ".join(f"2^{k}" for k in ks) + " |")
        print("|---|" + "---:|" * len(ks))
        for name in list(next(iter(secs.values())).keys()):
            print(f"| {name} | " + " | ".join(f"{secs[k].get(name, 0):,}" for k in ks) + " |")
        if len(ks) >= 2 and ks[0] in secs and ks[1] in secs:
            w0, w1 = secs[ks[0]]["whole proof"], secs[ks[1]]["whole proof"]
            print(f"\nWhole proof 2^{ks[0]} to 2^{ks[1]}: {w0:,} to {w1:,} bytes, ratio {w1 / w0:.3f}x (bar 2x).\n")

    print("## Which check catches each probe\n")
    pp = Path(a.dir) / "probes.csv"
    if pp.exists():
        probes = list(csv.DictReader(open(pp)))
        names = []
        for p in probes:
            if p["probe"] not in names:
                names.append(p["probe"])
        print("| probe | exit | verifier's REJECT line | rungs with this line |")
        print("|---|---:|---|---|")
        for n in names:
            lines = OrderedDict()
            for p in probes:
                if p["probe"] != n:
                    continue
                lines.setdefault((p["exit"], p["stderr"].replace("|", "\\|")), []).append(f"{p['shape']} 2^{p['point']}")
            for (ex, line), where in lines.items():
                allr = len(where) == sum(1 for p in probes if p["probe"] == n)
                print(f"| {n} | {ex} | {line} | {'every rung of both shapes' if allr else ', '.join(where)} |")
    print()

    print("## Build and host\n")
    h = Path(a.dir) / "HOST.txt"
    if h.exists():
        print("```")
        print(h.read_text().rstrip())
        print("```")
    print()

    print("## Per-stage attribution\n")
    attr = Path(a.dir) / "attribution.csv"
    if attr.exists():
        for run in (2, 1):
            out = subprocess.run([sys.executable, str(Path(__file__).with_name("verify-ladder-attrib.py")), str(attr), "--run", str(run), "--top", str(a.attrib_top)], capture_output=True, text=True)
            print(out.stdout)

if __name__ == "__main__":
    main()
