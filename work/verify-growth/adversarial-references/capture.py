#!/usr/bin/env python3
"""Evidence recorder. Commands are argv arrays; no shell interpolation."""
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import subprocess
import time

ARM = Path(__file__).resolve().parent
REPO = ARM.parents[2]
ART = ARM / "artifacts"
ENV = dict(os.environ, CARGO_HOME="/home/agent/.cargo", RUSTUP_HOME="/home/agent/.rustup",
           PATH="/home/agent/.cargo/bin:" + os.environ["PATH"], RUSTC_WRAPPER="", RUSTC_WORKSPACE_WRAPPER="")

def sha(path):
    p = Path(path)
    return {"path": str(p.relative_to(REPO)) if p.is_relative_to(REPO) else str(p),
            "bytes": p.stat().st_size, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}

def save(path, value):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(value, indent=2) + "\n")

def run(name, argv, cwd=REPO, stdin=None, timeout=1800, env=None):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.time()
    try:
        p = subprocess.run([str(a) for a in argv], cwd=cwd, env=env or ENV, input=stdin,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        code, out, err = p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        code, out, err = 127 if isinstance(e, OSError) else 124, b"", str(e).encode()
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    folder = ART / "commands"
    folder.mkdir(parents=True, exist_ok=True)
    op, ep = folder / (name + ".stdout"), folder / (name + ".stderr")
    op.write_bytes(out)
    ep.write_bytes(err)
    item = {"name": name, "argv": [str(a) for a in argv], "cwd": str(cwd),
            "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started)),
            "exit": code, "elapsed_s": time.time()-started,
            "child_user_s": after.ru_utime-before.ru_utime, "child_system_s": after.ru_stime-before.ru_stime,
            "child_cumulative_highwater_rss_kib": after.ru_maxrss,
            "rss_semantics": "cumulative child-process highwater, not stage-local RSS",
            "stdout": sha(op), "stderr": sha(ep)}
    save(folder / (name + ".json"), item)
    print(f"{name}: exit={code} wall={item['elapsed_s']:.3f}s", flush=True)
    return item, out, err

def hardware():
    data = {"hostname": platform.node(), "platform": platform.platform(),
            "affinity": sorted(os.sched_getaffinity(0)),
            "source_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip(),
            "branch": subprocess.check_output(["git", "branch", "--show-current"], cwd=REPO, text=True).strip(),
            "source_base": "a19cd9f35a8602ae5b0e06485a71b82483afcb20", "actual_cost": "UNKNOWN"}
    check=subprocess.run(['git','diff','--exit-code',data['source_base'],'--','crates','guests',
                         'Cargo.toml','Cargo.lock','.cargo','vendor'],cwd=REPO,capture_output=True,text=True)
    data['production_diff_to_source_base_exit']=check.returncode
    data['production_diff_to_source_base']=check.stdout
    data['production_diff_check_stderr']=check.stderr
    for path in ["/proc/cpuinfo", "/sys/fs/cgroup/cpu.max", "/sys/fs/cgroup/memory.max",
                 "/sys/fs/cgroup/cpuset.cpus.effective"]:
        try: data[path] = Path(path).read_text()
        except OSError as e: data[path] = str(e)
    save(ART / "hardware.json", data)
    return data

if __name__ == "__main__":
    import sys
    hardware()
    item, _, _ = run(sys.argv[1], sys.argv[2:])
    raise SystemExit(item["exit"])
