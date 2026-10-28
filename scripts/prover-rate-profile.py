#!/usr/bin/env python3
"""Sample the unchanged release CLI around its existing stderr stage marks.

CPU attribution is an estimate at marker receipt, in process-wide clock ticks.
RSS is the maximum observed total process RSS within an interval, not exclusive
stage allocation or an exact local maximum. Native wall intervals and the full
CLI's wait4 resource usage are retained separately. An incomplete run is never
reported as a completed profile.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import resource
import selectors
import subprocess
import threading
import time

TOP = set("build_vs prove_vs twist_regs twist_ram tape scan state shift store "
          "shout assemble pcs rom_open ram0_open serialize".split())
MARK = re.compile(r"^\[c3-timing\]\s+(\S+)\s+(start|\d+(?:\.\d+)?)")


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def proc_sample(pid, start):
    try:
        st = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
        status = {}
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            k, _, v = line.partition(":")
            if k in ("VmRSS", "VmHWM", "Threads"):
                status[k] = int(v.split()[0])
        return dict(t=time.monotonic() - start, user_ticks=int(st[11]),
                    sys_ticks=int(st[12]), rss_kib=status.get("VmRSS"),
                    lifetime_hwm_kib=status.get("VmHWM"),
                    threads=status.get("Threads"))
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return None


def summarize(events, ticks, completed):
    rows = []
    pending = []
    for event in events:
        label = event["label"]
        if label == "guest_exec":
            rows.append(dict(stage="cli_setup_and_guest_exec", intervals=[event]))
        elif label in TOP or label.startswith("v_"):
            rows.append(dict(stage=label, intervals=pending + [event]))
            pending = []
        else:
            pending.append(event)
    result = []
    for row in rows:
        intervals = row.pop("intervals")
        # VS has its own static clock; the shift submarks use independent
        # local Instants. Their top-level c3 marks already include all that
        # work. Only the remaining labels share c3::tmark's interval clock.
        native = [e["native_wall_s"] for e in intervals
                  if not e["label"].startswith(("vs:", "shift:"))]
        samples = [s for e in intervals for s in e["samples"]]
        start = intervals[0]["cpu_start"]
        end = intervals[-1]["cpu_end"]
        row.update(native_wall_s=sum(native) if all(x is not None for x in native) else None,
                   receipt_wall_s=intervals[-1]["received_t"] - intervals[0]["start_t"],
                   cpu_s_estimate=((end["user_ticks"] + end["sys_ticks"] -
                                    start["user_ticks"] - start["sys_ticks"]) / ticks)
                   if start and end else None,
                   local_sampled_total_rss_kib=max((s["rss_kib"] for s in samples
                                                    if s["rss_kib"] is not None), default=None),
                   cumulative_hwm_kib=max((s["lifetime_hwm_kib"] for s in samples
                                           if s["lifetime_hwm_kib"] is not None), default=None),
                   observed_threads_max=max((s["threads"] for s in samples
                                             if s["threads"] is not None), default=None),
                   sample_count=len(samples), work_units=None,
                   subintervals=[e["label"] for e in intervals])
        row["achieved_cpu_concurrency_estimate"] = (
            row["cpu_s_estimate"] / row["receipt_wall_s"]
            if row["cpu_s_estimate"] is not None and row["receipt_wall_s"] > 0 else None)
        result.append(row)
    return dict(complete=completed, stages=result, attribution_version=2,
                dangling_subintervals=[e["label"] for e in pending])


def record(args):
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        raise SystemExit("missing command after --")
    env_keys = ["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RAYON_NUM_THREADS",
                "MAGNETAR_THREADS", "MAGNETAR_TIMING", "MAGNETAR_RSS", "MAGNETAR_MMAP_KIB"]
    meta = dict(command=command, cwd=str(Path.cwd()),
                utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                uname=list(os.uname()), affinity=sorted(os.sched_getaffinity(0)),
                cpu_count=os.cpu_count(), clock_ticks=os.sysconf("SC_CLK_TCK"),
                sample_interval_s=args.interval,
                profiler_sha256=sha(Path(__file__).resolve()),
                env={k: os.environ.get(k) for k in env_keys}, identities={})
    for path in [Path(command[0])] + args.bind:
        meta["identities"][str(path)] = dict(sha256=sha(path), bytes=path.stat().st_size)
    for name in ["cpu.max", "cpuset.cpus.effective", "memory.max", "memory.current"]:
        p = Path("/sys/fs/cgroup") / name
        meta[name] = p.read_text().strip() if p.exists() else None
    meta["cpuinfo"] = Path("/proc/cpuinfo").read_text().split("\n\n")[0]
    for label, argv in [("source_commit", ["git", "rev-parse", "HEAD"]),
                        ("source_tree", ["git", "rev-parse", "HEAD^{tree}"]),
                        ("source_status", ["git", "status", "--porcelain"]),
                        ("rustc", ["rustc", "-Vv"]), ("cargo", ["cargo", "-V"])]:
        try:
            r = subprocess.run(argv, capture_output=True, text=True)
            meta[label] = dict(argv=argv, exit=r.returncode, stdout=r.stdout, stderr=r.stderr)
        except FileNotFoundError as e:
            meta[label] = dict(argv=argv, error=str(e))
    (out / "identity.json").write_text(json.dumps(meta, indent=2) + "\n")
    ticks = meta["clock_ticks"]
    start = time.monotonic()
    events, samples = [], []
    cpu_start = dict(user_ticks=0, sys_ticks=0)
    interval_start = 0.0
    last = None
    with (out / "stdout.log").open("wb") as stdout, (out / "stderr.log").open("wb") as stderr, \
            (out / "samples.jsonl").open("w", buffering=1) as raw, \
            (out / "events.jsonl").open("w", buffering=1) as journal:
        p = subprocess.Popen(command, stdout=stdout, stderr=subprocess.PIPE)
        reaped = []
        def reap_child():
            # Observe process completion independently of stderr parsing and
            # durable-event writes. Keep drain-inclusive wall for compatibility.
            _, status, usage = os.wait4(p.pid, 0)
            reaped.append((status, usage, time.monotonic() - start))
        reaper = threading.Thread(target=reap_child)
        reaper.start()
        (out / "pid").write_text(str(p.pid) + "\n")
        sel = selectors.DefaultSelector()
        sel.register(p.stderr, selectors.EVENT_READ)
        buffer = b""
        while sel.get_map():
            s = proc_sample(p.pid, start)
            if s:
                last = s
                samples.append(s)
                raw.write(json.dumps(s) + "\n")
            for key, _ in sel.select(args.interval):
                b = os.read(key.fileobj.fileno(), 65536)
                if not b:
                    sel.unregister(key.fileobj)
                    continue
                stderr.write(b)
                stderr.flush()
                buffer += b
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    m = MARK.match(line.decode("utf-8", errors="replace"))
                    if m:
                        endpoint = proc_sample(p.pid, start) or last
                        if endpoint:
                            samples.append(endpoint)
                            last = endpoint
                        received = time.monotonic() - start
                        e = dict(label=m[1], native_wall_s=None if m[2] == "start" else float(m[2]),
                                 received_t=received, start_t=interval_start, samples=samples,
                                 cpu_start=cpu_start, cpu_end=endpoint)
                        events.append(e)
                        # Write this interval once. Rewriting the full sample
                        # history at every marker delayed short-stage receipts
                        # until after child exit on the first e20 run.
                        journal.write(json.dumps(e) + "\n")
                        cpu_start, samples, interval_start = endpoint, [], received
        reaper.join()
        status, ru, native_wall = reaped[0]
        code = os.waitstatus_to_exitcode(status)
        p.returncode = code
        wall = time.monotonic() - start
    (out / "events.json").write_text(json.dumps(events) + "\n")
    proof_header = None
    if args.proof and args.proof.exists():
        with args.proof.open("rb") as f:
            b = f.read(16)
        if len(b) == 16 and b[:4] == b"MAGP":
            proof_header = dict(log2_t=int.from_bytes(b[8:12], "little"),
                                retired=int.from_bytes(b[12:16], "little"),
                                sha256=sha(args.proof), bytes=args.proof.stat().st_size)
    labels = [e["label"] for e in events]
    complete = (code == 0 and TOP.issubset(labels) and proof_header is not None and
                proof_header["log2_t"] == args.expected_log_t and
                (args.public is None or args.public.exists()))
    report = summarize(events, ticks, complete)
    all_samples = [s for e in events for s in e["samples"]] + samples
    gaps = [b["t"] - a["t"] for a, b in zip(all_samples, all_samples[1:])]
    report.update(exit=code, full_cli_wall_s=wall, full_cli_user_s=ru.ru_utime,
                  capture_version=3, native_cli_wall_s=native_wall,
                  observer_drain_s=wall - native_wall,
                  full_cli_system_s=ru.ru_stime, full_cli_cpu_s=ru.ru_utime + ru.ru_stime,
                  full_cli_ru_maxrss_kib=ru.ru_maxrss, proof=proof_header,
                  expected_log_t=args.expected_log_t, max_sample_gap_s=max(gaps, default=None),
                  unattributed_tail_wall_s=wall - interval_start,
                  cpu_attribution="estimated at asynchronous stderr receipt, all-thread process ticks",
                  rss_attribution="sampled stage-local total RSS lower bound; HWM is process lifetime")
    (out / "report.json").write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
    print(json.dumps({k: report[k] for k in ["complete", "exit", "native_cli_wall_s",
                                           "observer_drain_s", "full_cli_wall_s",
                                           "full_cli_cpu_s", "proof"]}))
    return 0 if complete else 1


def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("--out", type=Path, required=True)
    a.add_argument("--replay", action="store_true",
                   help="recompute attribution from preserved native events; does not run the CLI")
    a.add_argument("--bind", type=Path, action="append", default=[])
    a.add_argument("--proof", type=Path)
    a.add_argument("--public", type=Path)
    a.add_argument("--expected-log-t", type=int, default=20)
    a.add_argument("--interval", type=float, default=0.01)
    a.add_argument("command", nargs=argparse.REMAINDER)
    args = a.parse_args()
    if not math.isfinite(args.interval) or not 0.001 <= args.interval <= 1:
        a.error("--interval must be finite in [0.001,1] seconds")
    if args.replay:
        report_path = args.out / "report.json"
        report = json.loads(report_path.read_text())
        events_path = args.out / "events.json"
        events = json.loads(events_path.read_text()) if events_path.exists() else [
            json.loads(line) for line in (args.out / "events.jsonl").read_text().splitlines()]
        identity = json.loads((args.out / "identity.json").read_text())
        report.update(summarize(events, identity["clock_ticks"], report["complete"]))
        report["replayed_events_sha256"] = sha(args.out / "events.json")
        report_path.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
        print("REPLAYED_ATTRIBUTION_VERSION_2")
        return 0
    return record(args)


if __name__ == "__main__":
    raise SystemExit(main())
