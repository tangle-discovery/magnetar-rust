#!/usr/bin/env python3
"""Paired A/B stage profile: integrated head (base) against a candidate build.

For each pair the base and candidate provers run back to back on the same ELF,
seed and --cycles with MAGNETAR_TIMING=1; every proof is verified from a jail
directory that holds only vk.bin, proof.bin and public.json. Lifetime CPU and
peak RSS come from wait4 (the same numbers /usr/bin/time -v reports); per-stage
CPU is the /proc/<pid>/stat utime+stime delta between consecutive [c3-timing]
marks (a mark is printed when its stage ends), and per-stage peak RSS is VmHWM
at the mark. Whole core-us per cycle = (user+sys) / cycles * 1e6.

  python3 benches/prover-profile/paired_ab.py --base-bin target-base/release \
      --cand-bin target-cand/release --input seed.bin --out ab-out --pairs 2
Prints one markdown table per arm (mean over its runs), the per-run whole-prover
rows, and the host CPU model and core count. Exits 1 if any prove or verify fails.
"""
import argparse, json, os, platform, re, selectors, shutil, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MARK = re.compile(r"^\[c3-timing\]\s+(\S+)\s+(\S+)")


def default_threads():
    """The cgroup CPU quota when one is set (nproc honours it), else the affinity mask size."""
    try:
        quota, period = Path("/sys/fs/cgroup/cpu.max").read_text().split()
        if quota != "max":
            return max(1, int(quota) // int(period))
    except (OSError, ValueError):
        pass
    return len(os.sched_getaffinity(0))


def snap(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        status = dict(l.split(":", 1) for l in Path(f"/proc/{pid}/status").read_text().splitlines())
        return {"cpu_s": (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK"),
                "hwm_kib": int(status.get("VmHWM", "0 kB").split()[0]),
                "threads": int(status["Threads"])}
    except (OSError, KeyError, ValueError, IndexError):
        return None


def prove(argv, env, log):
    """Run the prover, return (exit, wall, user, sys, maxrss, marks[(label, wall, snap)])."""
    start = time.monotonic()
    p = subprocess.Popen([str(a) for a in argv], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env)
    sel = selectors.DefaultSelector(); sel.register(p.stderr, selectors.EVENT_READ)
    pending, marks, last = b"", [], None
    with open(log, "wb") as lf:
        while sel.get_map():
            s = snap(p.pid)
            if s: last = s
            for key, _ in sel.select(0.02):
                data = os.read(key.fd, 65536)
                if not data:
                    sel.unregister(key.fileobj); continue
                lf.write(data); pending += data
                while b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)
                    m = MARK.match(line.decode(errors="replace"))
                    if m:
                        marks.append((m.group(1), m.group(2), time.monotonic() - start, snap(p.pid) or last))
    _, status, usage = os.wait4(p.pid, 0)
    return (os.waitstatus_to_exitcode(status), time.monotonic() - start, usage.ru_utime, usage.ru_stime,
            usage.ru_maxrss, marks)


def stages_from(marks, total_cpu, total_rss):
    """Top-level stages only. A label with ':' is a sub-mark inside a stage: it does not move the
    CPU boundary, but tmark resets its clock, so a stage's elapsed is the sum of the printed values of
    its sub-marks and its own mark. The prover's self-verify marks (v_*) and the exit tail fold into one
    row so the stage rows sum to the lifetime CPU."""
    out, prev_cpu, acc_elapsed, tail_cpu0 = [], None, 0.0, None
    for label, val, wall, s in marks:
        if val != "start":
            acc_elapsed += float(val)
        if ":" in label:
            continue
        cpu = s["cpu_s"] if s else None
        if val == "start":
            prev_cpu = cpu; acc_elapsed = 0.0; continue
        if label.startswith("v_"):
            if tail_cpu0 is None: tail_cpu0 = prev_cpu
            continue
        out.append({"stage": label, "cpu_s": (cpu - prev_cpu) if (cpu is not None and prev_cpu is not None) else None,
                    "elapsed_s": acc_elapsed, "hwm_kib": s["hwm_kib"] if s else None})
        prev_cpu, acc_elapsed = cpu, 0.0
    start = tail_cpu0 if tail_cpu0 is not None else prev_cpu
    out.append({"stage": "cli_tail_selfverify_io", "cpu_s": total_cpu - (start or 0.0), "elapsed_s": None, "hwm_kib": total_rss})
    return out


def run_arm(name, bins, args, out, idx, env):
    d = out / f"run{idx:02d}-{name}"; d.mkdir(parents=True)
    vk = out / f"vk-{name}.bin"
    if not vk.exists():
        r = subprocess.run([bins / "magnetar-preprocess", "--program", args.program, "--vk", vk], capture_output=True, text=True)
        if r.returncode != 0: sys.exit(f"{name}: preprocess failed: {r.stderr[-400:]}")
    code, wall, ut, st, rss, marks = prove([bins / "magnetar-prove", "--program", args.program, "--input", args.input,
                                            "--cycles", args.cycles, "--proof", d / "proof.bin", "--public", d / "public.json"],
                                           env, d / "prove.stderr")
    if code != 0: sys.exit(f"{name}: prove exit {code}; see {d/'prove.stderr'}")
    jail = d / "jail"; jail.mkdir()
    for src, dst in ((vk, "vk.bin"), (d / "proof.bin", "proof.bin"), (d / "public.json", "public.json")):
        shutil.copy(src, jail / dst)
    t0 = time.monotonic()
    v = subprocess.run([bins / "magnetar-verify", "--vk", "vk.bin", "--cycles", str(args.cycles), "--proof", "proof.bin",
                        "--public", "public.json"], cwd=jail, capture_output=True, text=True)
    vms = (time.monotonic() - t0) * 1e3
    if v.returncode != 0: sys.exit(f"{name}: jailed verify FAILED exit {v.returncode}: {v.stderr[-400:]}")
    proof_bytes = (d / "proof.bin").stat().st_size
    rec = {"arm": name, "run": idx, "exit": code, "verify_ok": True, "verify_ms": round(vms, 2), "wall_s": wall,
           "user_s": ut, "sys_s": st, "cpu_s": ut + st, "core_us_per_cycle": (ut + st) / args.cycles * 1e6,
           "peak_rss_kib": rss, "proof_bytes": proof_bytes, "stages": stages_from(marks, ut + st, rss),
           "public_output": json.loads((d / "public.json").read_text()).get("output")}
    (d / "result.json").write_text(json.dumps(rec, indent=1) + "\n")
    print(f"  {name:5s} run{idx:02d}: cpu {ut+st:8.2f} s  {rec['core_us_per_cycle']:9.3f} core-us/cycle  wall {wall:7.2f} s  "
          f"rss {rss} KiB  proof {proof_bytes} B  verify {vms:.1f} ms OK", flush=True)
    return rec


def table(name, recs, cycles):
    print(f"\n### {name} (mean of {len(recs)} runs)\n")
    print("| stage | CPU s | core-us per cycle | elapsed s | peak RSS KiB | proof bytes |\n|---|---:|---:|---:|---:|---:|")
    labels = [s["stage"] for s in recs[0]["stages"]]
    for li, label in enumerate(labels):
        rows = [r["stages"][li] for r in recs if li < len(r["stages"]) and r["stages"][li]["stage"] == label]
        cpu = [s["cpu_s"] for s in rows if s["cpu_s"] is not None]
        el = [s["elapsed_s"] for s in rows if s["elapsed_s"] is not None]
        hw = [s["hwm_kib"] for s in rows if s["hwm_kib"] is not None]
        mc = sum(cpu) / len(cpu) if cpu else float("nan")
        print(f"| {label} | {mc:.2f} | {mc / cycles * 1e6:.3f} | {(sum(el)/len(el)) if el else float('nan'):.2f} | "
              f"{int(sum(hw)/len(hw)) if hw else 0} | |")
    cpu = sum(r["cpu_s"] for r in recs) / len(recs); wall = sum(r["wall_s"] for r in recs) / len(recs)
    rss = max(r["peak_rss_kib"] for r in recs); pb = recs[0]["proof_bytes"]
    print(f"| whole prover | {cpu:.2f} | {cpu / cycles * 1e6:.3f} | {wall:.2f} | {rss} | {pb} |")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-bin", type=Path, required=True); ap.add_argument("--cand-bin", type=Path, required=True)
    ap.add_argument("--program", type=Path, default=ROOT / "guests/scale/bin/fibonacci-scale.e16.elf")
    ap.add_argument("--input", type=Path, required=True); ap.add_argument("--cycles", type=int, default=65536)
    ap.add_argument("--pairs", type=int, default=2); ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--threads", type=int, default=default_threads(),
                    help="worker threads for both arms (default: cgroup cpu quota, else visible CPUs)")
    args = ap.parse_args()
    args.base_bin, args.cand_bin = args.base_bin.resolve(), args.cand_bin.resolve()
    args.program, args.input = args.program.resolve(), args.input.resolve()
    args.out.mkdir(parents=True, exist_ok=False)
    env = dict(os.environ, MAGNETAR_TIMING="1", MAGNETAR_THREADS=str(args.threads), RAYON_NUM_THREADS=str(args.threads))
    model = next((l.split(":", 1)[1].strip() for l in Path("/proc/cpuinfo").read_text().splitlines() if l.startswith("model name")), "?")
    print(f"host {platform.node()}  cpu {model}  cores visible {len(os.sched_getaffinity(0))}  threads {args.threads}  cycles {args.cycles}")
    print(f"base {args.base_bin.resolve()}\ncand {args.cand_bin.resolve()}\nprogram {args.program}  input {args.input}")
    recs = {"base": [], "cand": []}
    for i in range(args.pairs):
        order = ("base", "cand") if i % 2 == 0 else ("cand", "base")
        print(f"pair {i+1}: {order[0]} then {order[1]}", flush=True)
        for arm in order:
            recs[arm].append(run_arm(arm, args.base_bin if arm == "base" else args.cand_bin, args, args.out, i, env))
    outs = {r["public_output"] for a in recs.values() for r in a}
    print(f"\npublic outputs identical across arms: {len(outs) == 1}")
    for arm in ("base", "cand"): table(arm, recs[arm], args.cycles)
    b = sum(r["core_us_per_cycle"] for r in recs["base"]) / len(recs["base"])
    c = sum(r["core_us_per_cycle"] for r in recs["cand"]) / len(recs["cand"])
    print(f"\nwhole prover core-us per cycle: base {b:.3f}  cand {c:.3f}  change {(c-b)/b*100:+.1f}%")
    (args.out / "summary.json").write_text(json.dumps({"host": platform.node(), "cpu": model, "cycles": args.cycles,
        "threads": args.threads, "runs": recs}, indent=1) + "\n")


if __name__ == "__main__":
    main()
