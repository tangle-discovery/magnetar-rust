#!/usr/bin/env python3
"""Exact-build stage profile of one prove: per-stage wall from the prover's own
MAGNETAR_TIMING marks, lifetime user+system CPU and peak RSS from wait4, retired
count from the standalone runner, and the paper's cost model beside it.
Usage: stage-profile.py --program ELF --cycles N [--seed-hex HEX] [--out DIR] [--label L]
Prints a table and the line  STAGE_PROFILE <label> core_us_per_cycle=<x> retired=<r> wall_s=<w> cpu_s=<c> rss_kib=<m> proof_bytes=<b>
The paper's whole-prover budget: 12 cores / 7.2e6 cycles/s = 1.6667 core-us per cycle."""
import argparse, hashlib, json, os, platform, re, resource, subprocess, sys, tempfile, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
TOP = ["guest_exec","build_vs","prepare_pcs","prove_vs","twist_regs","twist_ram","tape","scan",
       "state","shift","store","shout","assemble","pcs","pcs_total","rom_open","ram0_open","serialize"]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--program", required=True)
    ap.add_argument("--cycles", type=int, required=True)
    ap.add_argument("--seed-hex", default="")
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--label", default="")
    ap.add_argument("--bin", type=Path, default=Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "release")
    a = ap.parse_args()
    work = Path(tempfile.mkdtemp(prefix="stage-profile."))
    seed = bytes.fromhex(a.seed_hex) if a.seed_hex else os.urandom(32)
    (work / "seed.bin").write_bytes(seed)
    rv = subprocess.run([str(a.bin / "rvrun"), a.program, seed.hex(), "--cycles", str(1 << 24)], capture_output=True, text=True)
    m = re.search(r"cycles:\s*(\d+)", rv.stdout + rv.stderr)
    retired = int(m.group(1)) if m else None
    env = dict(os.environ, MAGNETAR_TIMING="1")
    r0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    t0 = time.monotonic()
    p = subprocess.run([str(a.bin / "magnetar-prove"), "--program", a.program, "--input", str(work / "seed.bin"),
                        "--cycles", str(a.cycles), "--proof", str(work / "proof.bin"), "--public", str(work / "public.json")],
                       capture_output=True, text=True, env=env)
    wall = time.monotonic() - t0
    r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = (r1.ru_utime - r0.ru_utime) + (r1.ru_stime - r0.ru_stime)
    rss_kib = r1.ru_maxrss  # high-water mark of any child so far
    if p.returncode != 0:
        print(p.stderr[-2000:]); sys.exit(1)
    marks = re.findall(r"\[c3-timing\]\s+(\S+)\s+(start|[\d.]+)", p.stderr)
    st, verify = {}, 0.0
    for i, (lbl, val) in enumerate(marks):
        if val == "start": continue
        v = float(val)
        if lbl in TOP: st[lbl] = st.get(lbl, 0.0) + v
        elif lbl.startswith("v_"): verify += v
        else:
            owner = next((l2 for l2, _ in marks[i+1:] if l2 in TOP), "unattributed")
            st[owner] = st.get(owner, 0.0) + v
    tot = sum(st.values()) or 1.0
    proof_bytes = (work / "proof.bin").stat().st_size
    cupc = cpu / retired * 1e6 if retired else float("nan")
    print(f"# {a.label or a.program} cycles={a.cycles} retired={retired} wall {wall:.2f}s cpu {cpu:.2f}s rss {rss_kib} KiB proof {proof_bytes} B")
    print(f"# core-us per retired cycle: {cupc:.1f}  (paper whole-prover budget 1.6667)")
    print(f"# {'stage':<14}{'wall s':>9}{'share':>8}{'est core-us/cycle':>20}")
    rows = []
    for k, v in sorted(st.items(), key=lambda kv: -kv[1]):
        est = cupc * v / tot
        rows.append({"stage": k, "wall_s": round(v, 3), "share": round(v / tot, 4), "est_core_us_per_cycle": round(est, 2)})
        print(f"  {k:<14}{v:9.3f}{100*v/tot:7.1f}%{est:20.2f}")
    summary = f"STAGE_PROFILE {a.label or Path(a.program).name} core_us_per_cycle={cupc:.2f} retired={retired} wall_s={wall:.3f} cpu_s={cpu:.3f} rss_kib={rss_kib} proof_bytes={proof_bytes} selfverify_s={verify:.3f}"
    print(summary)
    if a.out:
        a.out.mkdir(parents=True, exist_ok=True)
        rec = dict(summary=summary, label=a.label, program=a.program, cycles=a.cycles, retired=retired, wall_s=wall, cpu_s=cpu,
                   core_us_per_cycle=cupc, rss_kib=rss_kib, proof_bytes=proof_bytes, selfverify_s=verify, stages=rows,
                   seed=seed.hex(), host=platform.node(), nproc=os.cpu_count(),
                   cpu_model=[l.strip() for l in subprocess.run(["lscpu"], capture_output=True, text=True).stdout.splitlines() if "Model name" in l],
                   rustc=subprocess.run(["rustc", "-V"], capture_output=True, text=True).stdout.strip(),
                   commit=subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip(),
                   prove_sha256=hashlib.sha256((a.bin / "magnetar-prove").read_bytes()).hexdigest(),
                   note="Stage wall from MAGNETAR_TIMING marks (a sub-mark is owned by the next top-level mark); est core-us/cycle splits the lifetime CPU by wall share, so parallel stages are over- and serial stages under-attributed; lifetime CPU and RSS are kernel wait4 counters.")
        (a.out / f"stage-profile-{a.label or 'run'}.json").write_text(json.dumps(rec, indent=1) + "\n")

if __name__ == "__main__":
    main()
