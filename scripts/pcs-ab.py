#!/usr/bin/env python3
"""pcs-ab.py — paired, interleaved A/B profile of magnetar-prove at one trace length.

Measurement protocol (prover-rate team): the candidate is paired against the
integrated head on the same host, every proof verified by the matching
magnetar-verify from a directory that holds no program file.  Runs are
interleaved base, cand, base, cand, ... for --pairs pairs.  For every prove:

  * whole-process CPU and peak RSS come from wait4 (ru_utime + ru_stime,
    ru_maxrss KiB — the same quantities `/usr/bin/time -v` reports as
    "User time", "System time" and "Maximum resident set size");
  * per-stage wall seconds come from the prover's own `[c3-timing]` lines
    (MAGNETAR_TIMING=1) and sub-phase wall seconds from `[mpcs-timing]`;
  * per-stage CPU seconds are the process CPU ticks (/proc/<pid>/stat
    utime+stime, all threads) sampled when each mark line arrives on the
    stderr pipe; the sum over stages reconciles with wait4 lifetime CPU to
    within the last stage's pipe latency and is reported beside it.

Whole core-us per cycle = (user + system CPU s) / cycles * 1e6.

Usage:
  scripts/pcs-ab.py --base-bin target-base/release --cand-bin target-cand/release \
      --program guests/scale/bin/fibonacci-scale.e16.elf --seed seed.bin \
      --cycles 65536 --pairs 2 --out /tmp/ab-run

Prints one table per side (median over its runs) and a side-by-side delta
table; writes every raw stderr log and a JSON receipt under --out.
"""
import argparse
import hashlib
import json
import os
import platform
import re
import selectors
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

MARK = re.compile(r"^\[(c3-timing|mpcs-timing)\]\s+(.+?)\s+(\d+\.\d+|start)(\s+s\b.*)?\s*$")


def proc_snapshot(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        status = Path(f"/proc/{pid}/status").read_text()
        d = {k: v.strip() for k, v in (l.split(":", 1) for l in status.splitlines() if ":" in l)}
        hz = os.sysconf("SC_CLK_TCK")
        return {"cpu_s": (int(stat[11]) + int(stat[12])) / hz,
                "hwm_kib": int(d.get("VmHWM", "0 kB").split()[0]),
                "threads": int(d.get("Threads", "0"))}
    except (FileNotFoundError, ProcessLookupError, IndexError, ValueError):
        return None


def cpu_model():
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run_prove(binary, program, seed, cycles, proof, public, log_path, threads):
    argv = [str(binary), "--program", str(program), "--input", str(seed), "--cycles", str(cycles),
            "--proof", str(proof), "--public", str(public)]
    env = {**os.environ, "MAGNETAR_TIMING": "1"}
    if threads:
        env["MAGNETAR_THREADS"] = str(threads)
    t0 = time.monotonic()
    p = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env)
    sel = selectors.DefaultSelector()
    sel.register(p.stderr, selectors.EVENT_READ)
    pending = b""
    marks = []
    lines = []
    while sel.get_map():
        for key, _ in sel.select(0.05):
            data = os.read(key.fd, 1 << 16)
            if not data:
                sel.unregister(key.fileobj)
                continue
            pending += data
            while b"\n" in pending:
                raw, pending = pending.split(b"\n", 1)
                s = raw.decode(errors="replace")
                lines.append(s)
                m = MARK.match(s)
                if m:
                    snap = proc_snapshot(p.pid) or {}
                    marks.append({"kind": m.group(1), "label": m.group(2).strip(),
                                  "wall_s": None if m.group(3) == "start" else float(m.group(3)),
                                  "tail": (m.group(4) or "").strip(),
                                  "cpu_cum_s": snap.get("cpu_s"), "hwm_kib": snap.get("hwm_kib"),
                                  "threads": snap.get("threads"), "t_s": time.monotonic() - t0})
    _, status, ru = os.wait4(p.pid, 0)
    wall = time.monotonic() - t0
    Path(log_path).write_text("\n".join(lines) + "\n")
    # Per-stage CPU: difference of cumulative process CPU between consecutive
    # c3 marks; the first mark ("start") anchors at its own snapshot.
    stages = []
    prev_cpu = None
    prev_hwm = None
    for mk in marks:
        if mk["kind"] != "c3-timing":
            continue
        if mk["wall_s"] is None:
            prev_cpu = mk["cpu_cum_s"]
            prev_hwm = mk["hwm_kib"]
            continue
        cpu = None if (prev_cpu is None or mk["cpu_cum_s"] is None) else mk["cpu_cum_s"] - prev_cpu
        stages.append({"stage": mk["label"], "wall_s": mk["wall_s"], "cpu_s": cpu, "hwm_kib": mk["hwm_kib"]})
        prev_cpu = mk["cpu_cum_s"]
        prev_hwm = mk["hwm_kib"]
    subphases = []
    prev_cpu = None
    for mk in marks:
        if mk["kind"] != "mpcs-timing":
            continue
        if mk["wall_s"] is None:
            prev_cpu = mk["cpu_cum_s"]
            continue
        cpu = None if (prev_cpu is None or mk["cpu_cum_s"] is None) else mk["cpu_cum_s"] - prev_cpu
        subphases.append({"phase": mk["label"], "wall_s": mk["wall_s"], "cpu_s": cpu, "tail": mk["tail"]})
        prev_cpu = mk["cpu_cum_s"]
    return {"argv": argv, "exit": os.waitstatus_to_exitcode(status), "wall_s": wall,
            "user_s": ru.ru_utime, "sys_s": ru.ru_stime, "cpu_s": ru.ru_utime + ru.ru_stime,
            "rss_kib": ru.ru_maxrss, "stages": stages, "subphases": subphases,
            "stage_cpu_sum_s": sum(s["cpu_s"] or 0.0 for s in stages)}


def run_verify(binary, jail, cycles):
    argv = [str(binary), "--vk", "vk.bin", "--cycles", str(cycles), "--proof", "proof.bin", "--public", "public.json"]
    t0 = time.monotonic()
    p = subprocess.Popen(argv, cwd=jail, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    _, err = p.communicate()
    return {"argv": argv, "exit": p.returncode, "wall_ms": (time.monotonic() - t0) * 1e3,
            "stderr_tail": err.decode(errors="replace")[-400:]}


def median(xs):
    xs = [x for x in xs if x is not None]
    return statistics.median(xs) if xs else None


def side_table(runs, cycles):
    """Median per stage over a side's runs: CPU s, core-us/cycle, wall s, HWM KiB."""
    names = []
    for r in runs:
        for s in r["stages"]:
            if s["stage"] not in names:
                names.append(s["stage"])
    rows = []
    for n in names:
        cpu = median([next((s["cpu_s"] for s in r["stages"] if s["stage"] == n), None) for r in runs])
        wall = median([next((s["wall_s"] for s in r["stages"] if s["stage"] == n), None) for r in runs])
        hwm = median([next((s["hwm_kib"] for s in r["stages"] if s["stage"] == n), None) for r in runs])
        rows.append({"stage": n, "cpu_s": cpu, "core_us_per_cycle": None if cpu is None else cpu / cycles * 1e6,
                     "wall_s": wall, "hwm_kib": hwm})
    cpu = median([r["cpu_s"] for r in runs])
    rows.append({"stage": "whole prover (wait4)", "cpu_s": cpu, "core_us_per_cycle": cpu / cycles * 1e6,
                 "wall_s": median([r["wall_s"] for r in runs]), "hwm_kib": median([r["rss_kib"] for r in runs])})
    return rows


def sub_table(runs, cycles):
    names = []
    for r in runs:
        for s in r["subphases"]:
            if s["phase"] not in names:
                names.append(s["phase"])
    rows = []
    for n in names:
        cpu = median([next((s["cpu_s"] for s in r["subphases"] if s["phase"] == n), None) for r in runs])
        wall = median([next((s["wall_s"] for s in r["subphases"] if s["phase"] == n), None) for r in runs])
        rows.append({"phase": n, "cpu_s": cpu, "core_us_per_cycle": None if cpu is None else cpu / cycles * 1e6, "wall_s": wall})
    return rows


def fmt(x, nd=3):
    return "-" if x is None else (f"{x:.{nd}f}" if isinstance(x, float) else str(x))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-bin", required=True, type=Path, help="directory holding the head's magnetar-* binaries")
    ap.add_argument("--cand-bin", required=True, type=Path, help="directory holding the candidate's binaries")
    ap.add_argument("--program", required=True, type=Path)
    ap.add_argument("--seed", required=True, type=Path, help="32-byte input file")
    ap.add_argument("--cycles", type=int, default=65536)
    ap.add_argument("--pairs", type=int, default=2)
    ap.add_argument("--threads", type=int, default=0, help="MAGNETAR_THREADS for both sides (0: binary default)")
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--expect-identical-proofs", action="store_true",
                    help="fail if base and cand proof bytes differ (representation-only changes)")
    ap.add_argument("--label-base", default="base")
    ap.add_argument("--label-cand", default="cand")
    args = ap.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    sides = {args.label_base: args.base_bin.resolve(), args.label_cand: args.cand_bin.resolve()}
    receipt = {"host": platform.node(), "cpu_model": cpu_model(), "cpus_online": os.cpu_count(),
               "sched_cpus": len(os.sched_getaffinity(0)), "kernel": platform.release(),
               "cycles": args.cycles, "program": str(args.program.resolve()), "program_sha256": sha256(args.program),
               "seed_hex": args.seed.read_bytes().hex(), "pairs": args.pairs, "threads": args.threads,
               "binaries": {k: {b: sha256(v / b) for b in ("magnetar-preprocess", "magnetar-prove", "magnetar-verify")}
                            for k, v in sides.items()},
               "runs": []}
    try:
        receipt["cpu_max"] = Path("/sys/fs/cgroup/cpu.max").read_text().strip()
        receipt["memory_max"] = Path("/sys/fs/cgroup/memory.max").read_text().strip()
    except OSError:
        pass
    # One verifying key per side from its own preprocess (keys must agree).
    vks = {}
    for k, b in sides.items():
        vk = out / f"vk-{k}.bin"
        r = subprocess.run([str(b / "magnetar-preprocess"), "--program", str(args.program), "--vk", str(vk)],
                           capture_output=True, text=True)
        if r.returncode != 0:
            sys.exit(f"preprocess failed for {k}: {r.stderr[-400:]}")
        vks[k] = vk.read_bytes()
    receipt["vk_bytes"] = len(vks[args.label_base])
    receipt["vk_identical"] = len(set(vks.values())) == 1
    proof_shas = {k: [] for k in sides}
    for pair in range(args.pairs):
        for k, b in sides.items():
            d = out / f"run-{pair}-{k}"
            jail = d / "jail"
            jail.mkdir(parents=True)
            (jail / "vk.bin").write_bytes(vks[k])
            pr = run_prove(b / "magnetar-prove", args.program, args.seed, args.cycles,
                           jail / "proof.bin", jail / "public.json", d / "prove.stderr.log", args.threads)
            if pr["exit"] != 0:
                sys.exit(f"prove failed ({k}, pair {pair}); see {d / 'prove.stderr.log'}")
            pr["proof_bytes"] = (jail / "proof.bin").stat().st_size
            pr["proof_sha256"] = sha256(jail / "proof.bin")
            pr["public"] = json.loads((jail / "public.json").read_text())
            vr = run_verify(b / "magnetar-verify", jail, args.cycles)
            if vr["exit"] != 0:
                sys.exit(f"verify REJECTED an honest proof ({k}, pair {pair}): {vr['stderr_tail']}")
            proof_shas[k].append(pr["proof_sha256"])
            receipt["runs"].append({"pair": pair, "side": k, "prove": pr, "verify": vr})
            (out / "receipt.partial.json").write_text(json.dumps(receipt, indent=1) + "\n")
            print(f"[pcs-ab] pair {pair} {k:>5}: cpu {pr['cpu_s']:.2f} s = {pr['cpu_s'] / args.cycles * 1e6:.1f} core-us/cycle, "
                  f"wall {pr['wall_s']:.2f} s, rss {pr['rss_kib']} KiB, proof {pr['proof_bytes']} B, verify {vr['wall_ms']:.0f} ms, "
                  f"stage-cpu-sum {pr['stage_cpu_sum_s']:.2f} s", flush=True)
            # Drop the proof once verified; keep public.json and logs.
            (jail / "proof.bin").unlink()
    receipt["proof_bytes"] = {k: [r["prove"]["proof_bytes"] for r in receipt["runs"] if r["side"] == k] for k in sides}
    receipt["proofs_identical_across_sides"] = len({s for v in proof_shas.values() for s in v}) == 1
    if args.expect_identical_proofs and not receipt["proofs_identical_across_sides"]:
        sys.exit("proof bytes differ between sides but --expect-identical-proofs was given")
    tables = {}
    for k in sides:
        runs = [r["prove"] for r in receipt["runs"] if r["side"] == k]
        tables[k] = {"stages": side_table(runs, args.cycles), "subphases": sub_table(runs, args.cycles)}
    receipt["tables"] = tables
    (out / "receipt.json").write_text(json.dumps(receipt, indent=1) + "\n")
    (out / "receipt.partial.json").unlink(missing_ok=True)
    # Side-by-side markdown.
    b, c = args.label_base, args.label_cand
    print(f"\nHost {receipt['host']}: {receipt['cpu_model']}, {receipt['sched_cpus']} CPUs schedulable "
          f"(cpu.max {receipt.get('cpu_max', '?')}), kernel {receipt['kernel']}; cycles {args.cycles}; {args.pairs} interleaved pairs; medians.")
    print(f"\n| stage | {b} CPU s | {b} core-us/cycle | {c} CPU s | {c} core-us/cycle | delta % | {b} wall s | {c} wall s |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|")
    cand_rows = {r["stage"]: r for r in tables[c]["stages"]}
    for r in tables[b]["stages"]:
        q = cand_rows.get(r["stage"])
        delta = None
        if q and r["cpu_s"] and q["cpu_s"] is not None:
            delta = (q["cpu_s"] - r["cpu_s"]) / r["cpu_s"] * 100
        print(f"| {r['stage']} | {fmt(r['cpu_s'], 2)} | {fmt(r['core_us_per_cycle'])} | {fmt(q and q['cpu_s'], 2)} | "
              f"{fmt(q and q['core_us_per_cycle'])} | {fmt(delta, 1)} | {fmt(r['wall_s'], 2)} | {fmt(q and q['wall_s'], 2)} |")
    for k in sides:
        runs = [r for r in receipt["runs"] if r["side"] == k]
        print(f"\n{k}: peak RSS KiB {[r['prove']['rss_kib'] for r in runs]}, proof bytes {[r['prove']['proof_bytes'] for r in runs]}, "
              f"verify ms {[round(r['verify']['wall_ms']) for r in runs]}, whole core-us/cycle {[round(r['prove']['cpu_s'] / args.cycles * 1e6, 1) for r in runs]}")
    print(f"\nproofs identical across sides: {receipt['proofs_identical_across_sides']}")
    print("\nSub-phases ([mpcs-timing], median CPU s / core-us per cycle / wall s):")
    print(f"\n| phase | {b} CPU s | {b} core-us/cycle | {b} wall s | {c} CPU s | {c} core-us/cycle | {c} wall s |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    cand_sub = {r["phase"]: r for r in tables[c]["subphases"]}
    seen = set()
    for r in tables[b]["subphases"] + [x for x in tables[c]["subphases"] if x["phase"] not in {y["phase"] for y in tables[b]["subphases"]}]:
        if r["phase"] in seen:
            continue
        seen.add(r["phase"])
        q = cand_sub.get(r["phase"])
        base_r = next((x for x in tables[b]["subphases"] if x["phase"] == r["phase"]), None)
        print(f"| {r['phase']} | {fmt(base_r and base_r['cpu_s'], 2)} | {fmt(base_r and base_r['core_us_per_cycle'])} | {fmt(base_r and base_r['wall_s'], 2)} | "
              f"{fmt(q and q['cpu_s'], 2)} | {fmt(q and q['core_us_per_cycle'])} | {fmt(q and q['wall_s'], 2)} |")
    print(f"\nreceipt: {out / 'receipt.json'}")


if __name__ == "__main__":
    main()
