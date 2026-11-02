#!/usr/bin/env python3
"""paired_e16.py: paired A/B stage profile of two prover builds on one host.

Runs the integrated head (base) and a candidate (cand) interleaved, ABBA order,
on one ELF and one seed, each prove under the external stage sampler
(measure.py: /proc CPU ticks at every [c3-timing] marker, wait4 lifetime
rusage), verifies every proof in a directory holding only key, proof and
public instance, and prints one markdown table per arm with one row per stage
and the whole prover:

| stage | CPU s | core-us per cycle | elapsed s | peak RSS KiB | proof bytes |

Stage CPU is the process-wide CPU tick delta between consecutive markers
(all threads), so stages sum to lifetime CPU up to tick resolution; the stage
RSS is the kernel VmHWM at the marker (a lower bound on the stage peak).
Whole-prover core-us per cycle = wait4 (user+system) / cycles * 1e6.

Usage:
  paired_e16.py --base DIR --cand DIR [--pairs 2] [--cycles 65536]
                [--program guests/scale/bin/fibonacci-scale.e16.elf]
                [--seed-hex HEX] --out DIR
DIR is a cargo target directory (its release/ holds the three binaries).
A failed verify or prove fails the run (exit 1) and is printed as such.
"""
import argparse
import json
import os
import shutil
import statistics
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MEASURE = Path(__file__).resolve().parent / "measure.py"
STAGES = ["guest_exec", "build_vs", "prepare_pcs", "prove_vs", "twist_regs", "twist_ram",
          "tape", "scan", "state", "shift", "store", "shout", "assemble", "pcs_total", "serialize", "selfverify"]


def run(argv, cwd=None, env=None):
    return subprocess.run([str(a) for a in argv], cwd=cwd, env=env, capture_output=True, text=True)


def prove_once(bins, program, seed, cycles, out):
    out.mkdir(parents=True)
    env = dict(os.environ, MAGNETAR_TIMING="1")
    p = subprocess.run([sys.executable, "-I", str(MEASURE), "--out", str(out / "prove"), "--",
                        str(bins / "magnetar-prove"), "--program", str(program), "--input", str(seed),
                        "--cycles", str(cycles), "--proof", str(out / "proof.bin"),
                        "--public", str(out / "public.json")], env=env, capture_output=True, text=True)
    final = json.loads((out / "prove" / "final.json").read_text())
    # Markers nest: sub-markers such as "pcs:commit" or "seq:bitbind[1]" arrive
    # inside a stage and the stage's own marker closes it, so a stage's CPU is
    # the sum of every marker delta since the previous stage marker. The
    # prover's self-verify tail (v_* markers) is one more stage, "selfverify".
    stages, subs = {}, {}
    prev_cpu, prev_wall = 0.0, 0.0
    acc_cpu = acc_wall = 0.0
    pending_subs = []
    for line in (out / "prove" / "events.jsonl").read_text().splitlines():
        ev = json.loads(line)
        txt = ev["line"]
        if not txt.startswith("[c3-timing] ") or not ev.get("snapshot"):
            continue
        name = txt.split()[1]
        snap = ev["snapshot"]
        d_cpu, d_wall = snap["cpu_s"] - prev_cpu, snap["wall_s"] - prev_wall
        prev_cpu, prev_wall = snap["cpu_s"], snap["wall_s"]
        acc_cpu += d_cpu
        acc_wall += d_wall
        top = name if name in STAGES else ("selfverify" if name.startswith("v_") else None)
        if top is None:
            pending_subs.append((name, d_cpu, d_wall))
            continue
        if top == "selfverify" and name != "v_pcs_total":
            continue
        stages[top] = {"cpu_s": acc_cpu, "elapsed_s": acc_wall, "hwm_kib": snap["hwm_kib_cumulative"]}
        for sub, c, w in pending_subs:
            key = f"{top}/{sub}"
            e = subs.setdefault(key, {"cpu_s": 0.0, "elapsed_s": 0.0})
            e["cpu_s"] += c
            e["elapsed_s"] += w
        pending_subs = []
        acc_cpu = acc_wall = 0.0
    proof_bytes = (out / "proof.bin").stat().st_size if (out / "proof.bin").exists() else -1
    return {"exit": p.returncode, "final": final, "stages": stages, "subs": subs, "proof_bytes": proof_bytes}


def verify_once(bins, cycles, out, vk):
    jail = out / "jail"
    jail.mkdir()
    for src, dst in ((vk, "vk.bin"), (out / "proof.bin", "proof.bin"), (out / "public.json", "public.json")):
        shutil.copy(src, jail / dst)
    p = run([bins / "magnetar-verify", "--vk", "vk.bin", "--cycles", cycles, "--proof", "proof.bin",
             "--public", "public.json"], cwd=jail)
    return p.returncode == 0


def table(arm, runs, cycles):
    lines = [f"### {arm}: {len(runs)} runs, median per cell", "",
             "| stage | CPU s | core-us per cycle | elapsed s | peak RSS KiB | proof bytes |",
             "|---|---:|---:|---:|---:|---:|"]
    names = [s for s in STAGES if any(s in r["stages"] for r in runs)]
    names += sorted({s for r in runs for s in r["stages"]} - set(names))
    for s in names:
        cpu = statistics.median(r["stages"][s]["cpu_s"] for r in runs if s in r["stages"])
        el = statistics.median(r["stages"][s]["elapsed_s"] for r in runs if s in r["stages"])
        hwm = statistics.median(r["stages"][s]["hwm_kib"] for r in runs if s in r["stages"])
        lines.append(f"| {s} | {cpu:.2f} | {cpu / cycles * 1e6:.3f} | {el:.2f} | {int(hwm)} | |")
    cpu = statistics.median(r["final"]["cpu_s"] for r in runs)
    el = statistics.median(r["final"]["elapsed_s"] for r in runs)
    rss = statistics.median(r["final"]["rss_kib_lifetime_peak"] for r in runs)
    pb = statistics.median(r["proof_bytes"] for r in runs)
    lines.append(f"| whole prover (wait4) | {cpu:.2f} | {cpu / cycles * 1e6:.3f} | {el:.2f} | {int(rss)} | {int(pb)} |")
    keys = sorted({k for r in runs for k in r["subs"]}, key=lambda k: -statistics.median(r["subs"].get(k, {"cpu_s": 0})["cpu_s"] for r in runs))
    if keys:
        lines += ["", f"sub-markers of {arm} (median CPU s, core-us per cycle):", ""]
        lines += [f"- {k}: {statistics.median(r['subs'].get(k, {'cpu_s': 0})['cpu_s'] for r in runs):.2f} s, "
                  f"{statistics.median(r['subs'].get(k, {'cpu_s': 0})['cpu_s'] for r in runs) / cycles * 1e6:.1f}" for k in keys[:12]]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", type=Path, required=True)
    ap.add_argument("--cand", type=Path, required=True)
    ap.add_argument("--pairs", type=int, default=2)
    ap.add_argument("--cycles", type=int, default=65536)
    ap.add_argument("--program", type=Path, default=ROOT / "guests/scale/bin/fibonacci-scale.e16.elf")
    ap.add_argument("--seed-hex", default="")
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=False)
    seed = a.out / "seed.bin"
    seed.write_bytes(bytes.fromhex(a.seed_hex) if a.seed_hex else os.urandom(32))
    arms = {"base": a.base.resolve() / "release", "cand": a.cand.resolve() / "release"}
    vks = {}
    for arm, bins in arms.items():
        vk = a.out / f"vk-{arm}.bin"
        p = run([bins / "magnetar-preprocess", "--program", a.program, "--vk", vk])
        if p.returncode != 0:
            print(f"{arm}: preprocess failed: {p.stderr[-400:]}")
            return 1
        vks[arm] = vk
    results = {arm: [] for arm in arms}
    ok = True
    for i in range(a.pairs):
        order = ["base", "cand"] if i % 2 == 0 else ["cand", "base"]
        for arm in order:
            out = a.out / f"pair{i}-{arm}"
            r = prove_once(arms[arm], a.program, seed, a.cycles, out)
            r["verified"] = r["exit"] == 0 and verify_once(arms[arm], a.cycles, out, vks[arm])
            ok &= r["verified"]
            results[arm].append(r)
            print(f"pair {i} {arm}: exit {r['exit']} verified {r['verified']} cpu {r['final']['cpu_s']:.2f} s "
                  f"= {r['final']['cpu_s'] / a.cycles * 1e6:.1f} core-us/cycle, elapsed {r['final']['elapsed_s']:.2f} s, "
                  f"rss {r['final']['rss_kib_lifetime_peak']} KiB, proof {r['proof_bytes']} B", flush=True)
    host = run(["sh", "-c", "grep -m1 'model name' /proc/cpuinfo | cut -d: -f2; nproc"]).stdout.split("\n")
    report = [f"# Paired 2^{a.cycles.bit_length() - 1} profile", "",
              f"host: {host[0].strip()}, {host[1].strip()} CPUs; program {a.program.relative_to(ROOT) if a.program.is_relative_to(ROOT) else a.program}; "
              f"seed {seed.read_bytes().hex()}; cycles {a.cycles}; pairs {a.pairs}; every proof verified: {ok}", ""]
    for arm in arms:
        report.append(table(arm, results[arm], a.cycles))
        report.append("")
    b = statistics.median(r["final"]["cpu_s"] for r in results["base"])
    c = statistics.median(r["final"]["cpu_s"] for r in results["cand"])
    report.append(f"whole prover: base {b / a.cycles * 1e6:.1f} -> cand {c / a.cycles * 1e6:.1f} core-us per cycle "
                  f"({(c - b) / b * 100:+.1f}%)")
    report.append(f"PAIRED_E16 {'PASS' if ok else 'FAIL'} base={b / a.cycles * 1e6:.1f} cand={c / a.cycles * 1e6:.1f} core-us/cycle")
    text = "\n".join(report)
    (a.out / "report.md").write_text(text + "\n")
    (a.out / "results.json").write_text(json.dumps(results, indent=1))
    print(text)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
