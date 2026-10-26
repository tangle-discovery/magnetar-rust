#!/usr/bin/env python3
"""Aggregate [c3-timing] marks from magnetar-prove stderr logs into stage tables.

Mark semantics (c3::tmark): each mark prints seconds since the PREVIOUS mark;
a top-level mark's value is that stage's trailing work; a sub-mark's value is
work of the currently-running stage, owned by the NEXT top-level mark to
appear (same rules as benches/stage-profile.sh). v_* marks are the post-proof
self-verify pass (excluded from prove walls).

Usage: attr_aggregate.py LOG [LOG ...]   # one table per log
"""
import re
import sys

TOP = [
    "guest_exec", "build_vs", "prove_vs", "twist_regs", "twist_ram", "tape",
    "scan", "state", "shift", "store", "shout", "assemble", "pcs",
    "rom_open", "ram0_open", "serialize",
]


def parse(path):
    marks = []
    walls = []
    for ln in open(path, errors="replace"):
        m = re.match(r"\[c3-timing\]\s+(\S+)\s+(start|[\d.]+)", ln)
        if m:
            marks.append((m.group(1), m.group(2)))
        else:
            m2 = re.match(r"PROVE_\S+ wall=([\d.]+)s", ln)
            if m2:
                walls.append(float(m2.group(1)))
    # split into runs at "guest_exec start"
    runs, cur = [], []
    for lbl, val in marks:
        if lbl == "guest_exec" and val == "start":
            if cur:
                runs.append(cur)
            cur = []
        cur.append((lbl, val))
    if cur:
        runs.append(cur)
    return runs, walls


def stage_seconds(run):
    st = {}
    for i, (lbl, val) in enumerate(run):
        if val == "start":
            continue
        v = float(val)
        if lbl in TOP:
            st[lbl] = st.get(lbl, 0.0) + v
        elif lbl.startswith("v_"):
            pass  # self-verify, not prove
        else:
            owner = "unattributed"
            for lbl2, _ in run[i + 1:]:
                if lbl2 in TOP:
                    owner = lbl2
                    break
            st[owner] = st.get(owner, 0.0) + v
    return st


def main():
    for path in sys.argv[1:]:
        runs, walls = parse(path)
        if not runs:
            print(f"# {path}: no marks")
            continue
        st = stage_seconds(runs[-1])
        tot = sum(st.values())
        wall = walls[-1] if walls else float("nan")
        print(f"# {path}: mark-sum {tot:.1f} s; /usr/bin/time wall {wall:.1f} s")
        rows = sorted(((k, v) for k, v in st.items() if v > 0), key=lambda x: -x[1])
        for k, v in rows:
            print(f"  {k:<12} {v:9.1f} s  {100 * v / max(tot, 1e-9):6.1f}%")


if __name__ == "__main__":
    main()
