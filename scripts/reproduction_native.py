#!/usr/bin/env python3
"""Independent native receipts. No dependence on Magnetar's summary verdicts."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import subprocess
import threading
import time


def digest(path):
    p = Path(path)
    return {"path": str(p.resolve()), "bytes": p.stat().st_size,
            "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}


def save(path, obj):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".new")
    tmp.write_text(json.dumps(obj, indent=2, allow_nan=False) + "\n")
    tmp.replace(p)


def read(path):
    try:
        return Path(path).read_text()
    except OSError as e:
        return str(e)


def host():
    cpuinfo = read("/proc/cpuinfo")
    return {"hostname": platform.node(), "uname": list(platform.uname()),
            "affinity": sorted(os.sched_getaffinity(0)),
            "cpuinfo_first_processor": cpuinfo.split("\n\n")[0],
            "logical_cpus_in_cpuinfo": cpuinfo.count("processor\t"),
            "self_status": read("/proc/self/status"),
            "cgroup": read("/proc/self/cgroup"),
            "limits": {p: read("/sys/fs/cgroup/" + p) for p in
                       ("cpu.max", "cpuset.cpus", "cpuset.cpus.effective", "memory.max",
                        "cpu.stat", "memory.events")},
            "pressure": read("/proc/pressure/cpu"),
            "boot_id": read("/proc/sys/kernel/random/boot_id"),
            "machine_id_sha256": hashlib.sha256(read("/etc/machine-id").encode()).hexdigest()}


def clean_env(extra=None):
    env = {"PATH": os.environ["PATH"], "HOME": "/home/agent", "LANG": "C.UTF-8",
           "TZ": "UTC", "MAGNETAR_THREADS": "4", "RAYON_NUM_THREADS": "4"}
    env.update(extra or {})
    return env


def landlock(allowed):
    """Deny reads/exec outside the allowlist, including every guest ELF path."""
    libc = ctypes.CDLL(None, use_errno=True)
    class Ruleset(ctypes.Structure):
        _fields_ = [("handled_access_fs", ctypes.c_uint64)]
    class Rule(ctypes.Structure):
        _pack_ = 1
        _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int)]
    mask = 1 | 4 | 8  # EXECUTE, READ_FILE, READ_DIR, supported since ABI 1
    abi = libc.syscall(444, 0, 0, 1)
    if abi < 1:
        raise OSError(ctypes.get_errno(), "Landlock ABI unavailable")
    attr = Ruleset(mask)
    fd = libc.syscall(444, ctypes.byref(attr), ctypes.sizeof(attr), 0)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "landlock_create_ruleset")
    try:
        for path in allowed:
            p = Path(path)
            if not p.exists():
                continue
            parent = os.open(str(p), os.O_PATH | os.O_CLOEXEC)
            try:
                rights = mask if p.is_dir() else (1 | 4)
                rule = Rule(rights, parent)
                if libc.syscall(445, fd, 1, ctypes.byref(rule), 0):
                    raise OSError(ctypes.get_errno(), "landlock_add_rule: " + str(p))
            finally:
                os.close(parent)
        if libc.prctl(38, 1, 0, 0, 0) or libc.syscall(446, fd, 0):
            raise OSError(ctypes.get_errno(), "landlock_restrict_self")
    finally:
        os.close(fd)


def run(argv, cwd, out, env=None, timeout=3600, affinity=None, jail=None):
    argv = [str(a) for a in argv]
    cwd, out = Path(cwd).resolve(), Path(out).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    env = dict(env or clean_env())
    before = host()
    input_files = {}
    for i, token in enumerate(argv):
        candidate = Path(token) if Path(token).is_absolute() else cwd / token
        if candidate.is_file():
            input_files[str(i)] = digest(candidate)
    argv0_path = Path(argv[0]) if Path(argv[0]).is_absolute() else cwd / argv[0]
    if not argv0_path.is_file():
        resolved = __import__("shutil").which(argv[0], path=env.get("PATH"))
        if resolved: input_files["0"] = digest(resolved)
    stop = threading.Event()
    observations = []
    expired = []

    def setup():
        os.setsid()
        if affinity is not None:
            os.sched_setaffinity(0, affinity)
        if jail is not None:
            landlock(jail)

    def monitor(pid):
        while not stop.is_set():
            try:
                status = Path(f"/proc/{pid}/status").read_text()
                fields = {ln.split(':', 1)[0]: ln.split(':', 1)[1].strip()
                          for ln in status.splitlines() if ln.startswith(
                              ("Threads:", "Cpus_allowed_list:", "VmRSS:", "VmHWM:"))}
                task_affinities = {t.name: sorted(os.sched_getaffinity(int(t.name))) for t in Path(f"/proc/{pid}/task").iterdir()}
                if not observations or task_affinities != observations[-1].get("_task_affinities_latest"):
                    fields["task_affinities"] = task_affinities
                observations.append({"_task_affinities_latest": task_affinities, "elapsed_ms": (time.monotonic_ns()-start)/1e6, **fields})
            except (OSError, ProcessLookupError):
                pass
            stop.wait(.005)

    def kill(pid):
        expired.append(True)
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    with open(str(out)+".stdout", "wb") as stdout, open(str(out)+".stderr", "wb") as stderr:
        start = time.monotonic_ns()
        try:
            proc = subprocess.Popen(argv, cwd=cwd, env=env, stdout=stdout, stderr=stderr,
                                    preexec_fn=setup)
        except Exception as e:
            receipt = {"argv": argv, "cwd": str(cwd), "env": env, "spawn_error": repr(e),
                       "host_before": before, "returncode": None}
            save(str(out)+".json", receipt)
            return receipt
        popen_return_ns = time.monotonic_ns()
        watcher = threading.Thread(target=monitor, args=(proc.pid,))
        watcher.start()
        timer = threading.Timer(timeout, kill, args=(proc.pid,))
        timer.start()
        _, status, usage = os.wait4(proc.pid, 0)
        end = time.monotonic_ns()
        proc.returncode = os.waitstatus_to_exitcode(status)
        timer.cancel()
        stop.set()
        watcher.join()
    for observation in observations:
        observation.pop("_task_affinities_latest", None)
    receipt = {"argv": argv, "cwd": str(cwd), "env": env, "input_files_before": input_files, "pid": proc.pid,
               "parent_spawn_setup_ms": (popen_return_ns-start)/1e6,
               "after_popen_wait_ms": (end-popen_return_ns)/1e6,
               "start_scope": "parent before Popen through wait4; spawn includes fork/affinity/Landlock/exec handshake, not isolated runtime initialization",
               "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "returncode": proc.returncode, "wait_status": status, "timeout": bool(expired),
               "wall_ms": (end-start)/1e6,
               "cpu_user_ms": usage.ru_utime*1000, "cpu_system_ms": usage.ru_stime*1000,
               "cpu_ms": (usage.ru_utime+usage.ru_stime)*1000,
               "maxrss_KiB_wait4": usage.ru_maxrss, "maxrss_scope": "this child plus waited descendants",
               "voluntary_switches": usage.ru_nvcsw, "involuntary_switches": usage.ru_nivcsw,
               "thread_observations": observations, "requested_affinity": affinity,
               "max_threads_sampled": max([int(o["Threads"]) for o in observations if "Threads" in o] or [0]),
               "sampling_period_ms": 5, "landlock_allowlist": jail,
               "host_before": before, "host_after_pressure": read("/proc/pressure/cpu"),
               "stdout": read(str(out)+".stdout"), "stderr": read(str(out)+".stderr")}
    save(str(out)+".json", receipt)
    return receipt


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--cwd", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--timeout", type=int, default=3600)
    ap.add_argument("--env", action="append", default=[])
    ap.add_argument("--cpus", default="")
    ap.add_argument("argv", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    cmd = a.argv[1:] if a.argv[:1] == ["--"] else a.argv
    r = run(cmd, a.cwd, a.out, clean_env(dict(x.split("=", 1) for x in a.env)),
            a.timeout, [int(x) for x in a.cpus.split(',')] if a.cpus else None)
    print(json.dumps({k: r.get(k) for k in ("returncode", "wall_ms", "cpu_ms", "spawn_error")}))
    raise SystemExit(0 if r.get("returncode") == 0 else 1)
