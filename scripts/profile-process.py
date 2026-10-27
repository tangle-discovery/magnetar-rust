#!/usr/bin/env python3
"""Linux process receipt: raw stderr events, sampled RSS, wait4 CPU totals.

No shell, no child grandchildren assumed. /proc samples are observational;
boundary observations made on stderr arrival are not exact call-site readings.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import selectors
import subprocess
import time


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read(path):
    try:
        return Path(path).read_text()
    except OSError as e:
        return "UNKNOWN: " + str(e)


def snapshot(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        status = dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines() if ":" in line)
        hz = os.sysconf("SC_CLK_TCK")
        return dict(monotonic_ns=time.monotonic_ns(), cpu_s=(int(stat[11])+int(stat[12]))/hz,
                    rss_kib=int(status['VmRSS'].split()[0]) if 'VmRSS' in status else None,
                    cumulative_hwm_kib=int(status['VmHWM'].split()[0]) if 'VmHWM' in status else None,
                    threads=int(status["Threads"]))
    except (OSError, KeyError, ValueError, IndexError):
        return None


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", required=True)
    p.add_argument("--repo", required=True)
    p.add_argument("--interval", type=float, default=.02)
    p.add_argument("argv", nargs=argparse.REMAINDER)
    a = p.parse_args()
    argv = a.argv[1:] if a.argv[:1] == ["--"] else a.argv
    if not argv or a.interval <= 0:
        p.error("command and positive interval required")
    out = Path(a.out).resolve()
    out.mkdir(parents=True, exist_ok=False)
    repo = Path(a.repo).resolve()
    meta = dict(argv=argv, cwd=str(repo), start_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                source_commit=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip(),
                source_tree=subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=repo, text=True).strip(),
                source_status=subprocess.check_output(["git", "status", "--porcelain"], cwd=repo, text=True),
                binary_sha256=digest(argv[0]), affinity=sorted(os.sched_getaffinity(0)),
                sample_interval_requested_s=a.interval, clock_ticks_per_s=os.sysconf("SC_CLK_TCK"),
                env={k:v for k,v in os.environ.items() if k.startswith(("MAGNETAR_", "RAYON_")) or k in
                     ['CARGO_HOME','CARGO_TARGET_DIR','CARGO_ENCODED_RUSTFLAGS','CARGO_BUILD_RUSTFLAGS',
                      'CARGO_PROFILE_RELEASE_OPT_LEVEL','RUSTFLAGS','RUSTC_WRAPPER','RUSTUP_HOME','RUSTUP_TOOLCHAIN']},
                proc_cpuinfo=read("/proc/cpuinfo"), proc_meminfo=read("/proc/meminfo"), uname=list(os.uname()),
                cpu_online=read('/sys/devices/system/cpu/online'), proc_cgroup=read('/proc/self/cgroup'),
                cgroup={k:read("/sys/fs/cgroup/"+k) for k in ["cpu.max", "cpu.stat", "cpuset.cpus.effective", "memory.max", "memory.current", "memory.peak", "memory.events"]},
                inputs={})
    for flag in ["--program", "--input", "--vk"]:
        if flag in argv:
            path = argv[argv.index(flag)+1]
            meta["inputs"][flag] = dict(path=path, sha256=digest(path))
    (out/"start.json").write_text(json.dumps(meta, indent=2)+"\n")
    with (out/"stdout.log").open("wb") as stdout, (out/"stderr.log").open("wb") as stderr, (out/"samples.jsonl").open("w") as samples, (out/"events.jsonl").open("w") as events:
        start = time.monotonic_ns()
        observer_start = time.process_time_ns()
        child = subprocess.Popen(argv, cwd=repo, stdout=stdout, stderr=subprocess.PIPE)
        (out/"pid").write_text(str(child.pid)+"\n")
        sel = selectors.DefaultSelector()
        sel.register(child.stderr, selectors.EVENT_READ)
        pending = b""
        count, maximum, max_gap, prev, next_sample = 0, 0, 0, start, time.monotonic()
        while sel.get_map():
            now = time.monotonic()
            if now >= next_sample:
                s = snapshot(child.pid)
                if s:
                    samples.write(json.dumps(s)+"\n")
                    maximum = max(maximum, s["rss_kib"] or 0)
                    max_gap = max(max_gap, s["monotonic_ns"]-prev)
                    prev = s["monotonic_ns"]
                    count += 1
                next_sample = now+a.interval
            for key, _ in sel.select(max(0, next_sample-time.monotonic())):
                data = os.read(key.fileobj.fileno(), 65536)
                if not data:
                    sel.unregister(key.fileobj)
                    continue
                stderr.write(data)
                stderr.flush()
                pending += data
                while b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)
                    events.write(json.dumps(dict(arrival_monotonic_ns=time.monotonic_ns(), line=line.decode(errors="replace"), observation=snapshot(child.pid)))+"\n")
                    events.flush()
        _, status, usage = os.wait4(child.pid, 0)
        end = time.monotonic_ns()
        child.returncode = os.waitstatus_to_exitcode(status)
        outputs = {}
        for flag in ["--proof", "--public", "--vk"]:
            if flag in argv:
                path = argv[argv.index(flag)+1]
                if Path(path).exists():
                    outputs[flag] = dict(path=path, sha256=digest(path), bytes=Path(path).stat().st_size)
        result = dict(returncode=child.returncode, start_monotonic_ns=start, end_monotonic_ns=end,
                      wall_s=(end-start)/1e9, user_cpu_s=usage.ru_utime, system_cpu_s=usage.ru_stime,
                      cpu_s=usage.ru_utime+usage.ru_stime, achieved_parallelism=(usage.ru_utime+usage.ru_stime)/((end-start)/1e9),
                      process_maxrss_kib=usage.ru_maxrss, sampled_maxrss_kib=maximum, samples=count,
                      sample_max_gap_s=max_gap/1e9, outputs=outputs,
                      observer_cpu_s=(time.process_time_ns()-observer_start)/1e9,
                      cgroup_end={k:read("/sys/fs/cgroup/"+k) for k in ["cpu.stat", "memory.current", "memory.peak", "memory.events"]})
        (out/"result.json").write_text(json.dumps(result, indent=2)+"\n")
        print(json.dumps(result))
        return child.returncode if child.returncode >= 0 else 128-child.returncode


if __name__ == "__main__":
    raise SystemExit(main())
