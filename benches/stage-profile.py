#!/usr/bin/env python3
"""Linux process stage accounting, strict validation, retained CLI rejection probes.

Native rows partition one process clock, including nested VS marks. ru_maxrss
is a process lifetime high-water, NOT a resettable stage-local peak. Sampled RSS
is a lower bound sampled at 20ms, separately named. CPU/wall is observed average
parallelism, not a configured thread count. Work counts are logical units, not
hardware instructions, GF multiplies, or an inferred paper operation count.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

TOP = ["cli_read_load", "cli_preprocess", "guest_exec", "build_vs", "prove_vs",
       "twist_regs", "twist_ram", "tape", "scan", "state", "shift", "store",
       "shout", "assemble", "pcs", "rom_open", "ram0_open", "serialize", "cli_encode",
       "v_parse", "v_verify_vs", "v_twist_regs", "v_twist_ram", "v_tape", "v_scan",
       "v_state", "v_shift", "v_store", "v_shout", "v_assemble", "v_pcs_decode",
       "v_pcs", "v_rom_open", "v_ram0_open", "cli_output"]
SUB = ["vs:z_tables", "vs:outer", "vs:minner_prep", "vs:vw", "vs:segs",
       "pcs:build_g", "pcs:pack", "pcs:commit", "pcs:batch", "pcs:ringswitch"]
FIELDS = ["mono_s", "wall_s", "user_s", "system_s", "rss_kib", "rss_now_kib", "threads"]


def read(path):
    try:
        return Path(path).read_text().strip()
    except OSError as e:
        return "UNKNOWN:" + str(e)


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def dump(path, obj):
    Path(path).write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n")


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def hardware():
    cg = ["cpu.max", "cpu.stat", "cpuset.cpus.effective", "memory.max", "memory.events"]
    return dict(utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                platform=platform.platform(), cpuinfo="\n".join(read("/proc/cpuinfo").split("\n\n")[0].splitlines()),
                affinity=sorted(os.sched_getaffinity(0)), cpu_pressure=read("/proc/pressure/cpu"), cgroup=read("/proc/self/cgroup"),
                limits={p: read("/sys/fs/cgroup/" + p) for p in cg},
                environment={k: v for k, v in os.environ.items()
                             if k.startswith("MAGNETAR_") or k in ("RAYON_NUM_THREADS", "RUSTFLAGS")})


def execute(argv, directory, name, env=None):
    """wait4 supplies exact child process CPU/HWM; no cumulative children peaks."""
    directory = Path(directory)
    dump(directory / (name + ".command.json"), dict(argv=list(map(str, argv)), cwd=os.getcwd(),
                                                 env=env or {}, start=hardware()))
    start = time.monotonic()
    with open(directory / (name + ".stdout"), "wb") as out, open(directory / (name + ".stderr"), "wb") as err, \
         open(directory / (name + ".samples.tsv"), "w") as samples:
        samples.write("mono_s\trss_kib\tthreads\n")
        child = subprocess.Popen(list(map(str, argv)), stdout=out, stderr=err,
                                 env={**os.environ, **(env or {})})
        dump(directory / (name + ".pid.json"), dict(pid=child.pid, argv=list(map(str, argv))))
        while True:
            pid, status, usage = os.wait4(child.pid, os.WNOHANG)
            if pid:
                child.returncode = os.waitstatus_to_exitcode(status)
                break
            try:
                st = Path(f"/proc/{child.pid}/status").read_text()
                v = {line.split(":", 1)[0]: line.split()[1] for line in st.splitlines()
                     if line.startswith(("VmRSS:", "Threads:"))}
                if "VmRSS" in v and "Threads" in v:
                    samples.write(f"{time.monotonic():.9f}\t{v['VmRSS']}\t{v['Threads']}\n")
                    samples.flush()
            except FileNotFoundError:
                pass
            time.sleep(0.02)
    result = dict(returncode=child.returncode, wall_s=time.monotonic() - start,
                  user_s=usage.ru_utime, system_s=usage.ru_stime, rss_kib=usage.ru_maxrss,
                  end_limits=hardware()["limits"])
    dump(directory / (name + ".receipt.json"), result)
    return result


def parse_log(path):
    marks, work = [], {}
    for line in Path(path).read_text().splitlines():
        if line.startswith("[stage-profile-error]"):
            raise ValueError(line)
        if line.startswith("[stage-work] "):
            d = dict(t.split("=", 1) for t in line.split()[1:])
            key = d["stage"] + ":" + d["unit"]
            if key in work:
                raise ValueError("duplicate work " + key)
            work[key] = int(d["count"])
        if line.startswith("[stage-profile] "):
            d = dict(t.split("=", 1) for t in line.split()[1:])
            for key in FIELDS:
                d[key] = float(d[key])
                if not math.isfinite(d[key]) or d[key] < 0:
                    raise ValueError("invalid " + key)
            if d["threads"] < 1 or d["rss_kib"] < 1 or d["rss_now_kib"] < 1:
                raise ValueError("invalid process accounting")
            if marks and d["mono_s"] <= marks[-1]["mono_s"]:
                raise ValueError("non-monotone clock")
            marks.append(d)
    if not marks or marks[0]["stage"] != "profile_start":
        raise ValueError("missing profile start")
    labels = [m["stage"] for m in marks]
    if [s for s in labels if s in TOP] != TOP:
        raise ValueError("missing, duplicated, reordered or truncated top stages")
    for key in SUB:
        if labels.count(key) != 1:
            raise ValueError("missing or duplicate substage " + key)
    for key in ["trace:requested_cycles", "trace:padded_virtual_rows", "trace:retired_rv64i",
                "trace:virtual_rows_through_first_halted", "trace:witness_columns", "trace:rom_rows",
                "pcs:g_bits", "pcs:packed_f128_elements", "pcs:evaluation_claims"]:
        if work.get(key, 0) <= 0:
            raise ValueError("missing or invalid work " + key)
    for i, m in enumerate(marks[1:], 1):
        if m["stage"] not in TOP:
            owner = next((n["stage"] for n in marks[i+1:] if n["stage"] in TOP), None)
            if owner is None:
                raise ValueError("unowned substage")
        else:
            owner = m["stage"]
        m["owner"] = owner
        m["start_mono_s"] = marks[i-1]["mono_s"]
    return marks, work


def summarize(log, samples, proof, expect=None):
    marks, work = parse_log(log)
    b = Path(proof).read_bytes()
    if len(b) < 16 or b[:4] != b"MAGP":
        raise ValueError("bad proof header")
    log_t = int.from_bytes(b[8:12], "little")
    retired = int.from_bytes(b[12:16], "little")
    if expect is not None and log_t != expect:
        raise ValueError(f"expected log2T {expect}, observed {log_t}")
    if work["trace:padded_virtual_rows"] != 1 << log_t or work["trace:retired_rv64i"] != retired:
        raise ValueError("proof header/native work mismatch")
    if not 0 < retired <= work["trace:virtual_rows_through_first_halted"] <= 1 << log_t:
        raise ValueError("invalid trace geometry")
    sampled = []
    for line in Path(samples).read_text().splitlines()[1:]:
        t, rss, threads = map(float, line.split())
        if not all(math.isfinite(v) and v >= 0 for v in (t, rss, threads)):
            raise ValueError("invalid sample")
        sampled.append((t, rss, threads))
    if not sampled:
        raise ValueError("missing process samples")
    rows = {}
    for m in marks[1:]:
        owner = m["owner"]
        row = rows.setdefault(owner, dict(stage=owner, wall_s=0, user_s=0, system_s=0,
                                         rss_kib=0, sampled_rss_kib=0, boundary_threads_max=0,
                                         sampled_threads_max=0))
        for key in ("wall_s", "user_s", "system_s"):
            row[key] += m[key]
        row["rss_kib"] = max(row["rss_kib"], m["rss_kib"])
        row["boundary_threads_max"] = max(row["boundary_threads_max"], m["threads"])
        interval = [(rss, th) for t, rss, th in sampled if m["start_mono_s"] <= t <= m["mono_s"]]
        row["sampled_rss_kib"] = max([row["sampled_rss_kib"], *[rss for rss, _ in interval]])
        row["sampled_threads_max"] = max([row["sampled_threads_max"], *[th for _, th in interval]])
    for m in marks[1:]:
        m["work_unit"] = "logical_padded_virtual_rows"
        m["work_units"] = work["trace:padded_virtual_rows"]
        if m["stage"].startswith("pcs:"):
            m["work_unit"] = "packed_f128_elements"
            m["work_units"] = work["pcs:packed_f128_elements"]
    for name, r in rows.items():
        r["cpu_parallelism"] = (r["user_s"] + r["system_s"]) / r["wall_s"] if r["wall_s"] else 0
        r["work_units"] = work["trace:padded_virtual_rows"]
        r["work_unit"] = "logical_padded_virtual_rows"
        if name == "guest_exec":
            r.update(work_units=work["trace:virtual_rows_through_first_halted"], work_unit="virtual_rows_through_first_halted")
        elif name == "pcs":
            r.update(work_units=work["pcs:packed_f128_elements"], work_unit="packed_f128_elements")
        elif name.startswith("cli_"):
            r.update(work_units=1, work_unit="CLI_phase")
        if not r["sampled_rss_kib"]:
            r["sampled_rss_kib"] = None  # interval shorter than sample period; never claim zero RSS
            r["sampled_threads_max"] = None
    return dict(rows=list(rows.values()), intervals=marks[1:], work=work, log2_t=log_t,
                retired=retired, proof_bytes=len(b), rss_semantics="process lifetime ru_maxrss high-water at boundaries; not attributable stage peak",
                sampling="20ms lower-bound RSS/task count; null if no sample in interval")


def calibration(log):
    log = Path(log)
    parse_log(log)
    text = log.read_text()
    variants = dict(missing=text.replace("user_s=", "lost_user_s=", 1),
                    nan=text.replace("wall_s=0.000000000", "wall_s=NaN", 1),
                    truncated=text[:text.rfind("[stage-profile] stage=cli_output")],
                    self_report="PROFILE_VALID marks=999 work_counts=999\nPROFILE_COMPLETE all\n")
    for name, value in variants.items():
        p = log.parent / ("canary-" + name + ".log")
        p.write_text(value)
        try:
            parse_log(p)
        except (ValueError, KeyError, IndexError):
            print("CANARY_REJECT", name)
        else:
            raise ValueError("accepted degraded log " + name)
    print("CALIBRATION_PASS known-good and 4 degraded logs")


def battery(repo, bin_dir, guest, run, cycles):
    pre, verify = bin_dir / "magnetar-preprocess", bin_dir / "magnetar-verify"
    def run_check(name, argv, accept):
        r = execute(argv, run, name)
        if (r["returncode"] == 0) != accept:
            raise ValueError("CLI probe failed: " + name)
        return dict(name=name, accepted=r["returncode"] == 0)
    vk, proof, public = run / "vk.bin", run / "proof.bin", run / "public.json"
    checks = [run_check("preprocess", [pre, "--program", guest, "--vk", vk], True)]
    if not 0 < vk.stat().st_size <= 4096:
        raise ValueError("vk cap")
    jail = run / "jail"
    jail.mkdir()
    for p in (vk, proof, public):
        (jail / p.name).write_bytes(p.read_bytes())
    base = [verify, "--vk", jail / vk.name, "--cycles", str(cycles), "--proof", jail / proof.name, "--public", jail / public.name]
    checks.append(run_check("jail-verify", base, True))
    b = proof.read_bytes()
    for i, pos in enumerate(sorted(set([0, 8, 12] + [i * (len(b)-1)//16 for i in range(17)]))):
        changed = bytearray(b)
        changed[pos] ^= 1
        fp = run / f"flip-{pos}.bin"
        fp.write_bytes(changed)
        args = base.copy(); args[6] = fp
        checks.append(run_check(f"reject-flip-{pos}", args, False))
        fp.unlink()
    d = json.loads(public.read_text())
    if not d["output"]:
        raise ValueError("wrong-output probe requires output")
    d["output"] = (bytes([bytes.fromhex(d["output"])[0] ^ 1]) + bytes.fromhex(d["output"])[1:]).hex()
    bad = run / "public.bad.json"; dump(bad, d)
    args = base.copy(); args[8] = bad
    checks.append(run_check("reject-output", args, False))
    # A second committed program, never the profiled ELF.
    guest2 = repo / "guests" / ("hot-cell-increment.elf" if guest.name == "fibonacci.elf" else "fibonacci.elf")
    vk2 = run / "vk2.bin"
    checks.append(run_check("preprocess-cross-key", [pre, "--program", guest2, "--vk", vk2], True))
    args = base.copy(); args[2] = vk2
    checks.append(run_check("reject-cross-key", args, False))
    dump(run / "battery.json", checks)
    return checks


def run(args):
    repo = args.repo.resolve()
    bins = Path(os.environ.get("CARGO_TARGET_DIR", str(repo / "target"))) / "release"
    bins = bins.resolve()
    out = args.out.resolve() if args.out else Path.cwd() / time.strftime("stage-profile-%Y%m%dT%H%M%SZ", time.gmtime())
    out.mkdir(parents=True, exist_ok=False)
    files = git(repo, "ls-files").splitlines()
    source_hashes = {f: sha(repo / f) for f in files if (repo / f).is_file()}
    receipt = dict(commit=git(repo, "rev-parse", "HEAD"), tree=git(repo, "rev-parse", "HEAD^{tree}"),
                   status=git(repo, "status", "--porcelain"), source_hashes=source_hashes,
                   source_sha256=hashlib.sha256(json.dumps(source_hashes, sort_keys=True).encode()).hexdigest(),
                   binary_hashes={b: sha(bins / b) for b in ("magnetar-prove", "magnetar-preprocess", "magnetar-verify")},
                   hardware=hardware(), argv=sys.argv, script_sha256=sha(__file__))
    dump(out / "manifest.json", receipt)
    (out / "source.diff").write_text(git(repo, "diff", "HEAD", "--binary") + "\n")
    guests = args.guest or ["guests/fibonacci.elf", "guests/sha256-merkle-path.elf"]
    summary = []
    for guest_name in guests:
        guest = (repo / guest_name).resolve()
        for rep in range(args.reps):
            rd = out / (guest.stem + f".rep{rep+1}"); rd.mkdir()
            (rd / "seed.bin").write_bytes(bytes.fromhex(args.seed_hex))
            dump(rd / "input.json", dict(guest=str(guest), guest_sha256=sha(guest), seed_hex=args.seed_hex,
                                         seed_sha256=sha(rd / "seed.bin"), cycles=args.cycles))
            cmd = [bins / "magnetar-prove", "--program", guest, "--input", rd / "seed.bin", "--cycles", str(args.cycles),
                   "--proof", rd / "proof.bin", "--public", rd / "public.json"]
            print(f"PROFILE_LAUNCH {guest.name} rep={rep+1} out={rd}", flush=True)
            r = execute(cmd, rd, "prove", {"MAGNETAR_PROFILE": "1", "MAGNETAR_TIMING": "1"})
            if r["returncode"] != 0:
                raise ValueError(f"prover failed rc={r['returncode']}; preserved {rd}")
            result = summarize(rd / "prove.stderr", rd / "prove.samples.tsv", rd / "proof.bin", args.expect_log2_t)
            calibration(rd / "prove.stderr")
            marked = {k: sum(m[k] for m in result["intervals"]) for k in ("wall_s", "user_s", "system_s")}
            for key in marked:
                if marked[key] > r[key] + 0.05:
                    raise ValueError("native accounting exceeds whole process " + key)
            result["marked_totals"] = marked
            result["process"] = r
            result["output_hashes"] = {f: sha(rd / f) for f in ("proof.bin", "public.json")}
            result["battery"] = battery(repo, bins, guest, rd, args.cycles)
            result["guest"] = guest.name
            dump(rd / "summary.json", result)
            (rd / "summary.tsv").write_text("stage\twall_s\tuser_s\tsystem_s\trss_kib\tsampled_rss_kib\twork_units\twork_unit\tcpu_parallelism\tboundary_threads_max\tsampled_threads_max\n" + "".join(
                "\t".join(str(row[k]) for k in ("stage", "wall_s", "user_s", "system_s", "rss_kib", "sampled_rss_kib", "work_units", "work_unit", "cpu_parallelism", "boundary_threads_max", "sampled_threads_max")) + "\n" for row in result["rows"]))
            summary.append(dict(guest=guest.name, rep=rep+1, log2_t=result["log2_t"], retired=result["retired"], process=r,
                                proof_bytes=result["proof_bytes"], checks=len(result["battery"])))
            dump(out / "summary.json", summary)
            print(f"PROFILE_COMPLETE {guest.name} log2T={result['log2_t']} retired={result['retired']} checks={len(result['battery'])}", flush=True)
    if receipt["binary_hashes"] != {b: sha(bins / b) for b in receipt["binary_hashes"]}:
        raise ValueError("binary changed during profile run")
    dump(out / "complete.json", dict(runs=len(summary), status="complete"))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="mode", required=True)
    q = sub.add_parser("run")
    q.add_argument("--repo", type=Path, required=True)
    q.add_argument("--guest", action="append")
    q.add_argument("--cycles", type=int, default=4096)
    q.add_argument("--expect-log2-t", type=int)
    q.add_argument("--reps", type=int, default=3)
    q.add_argument("--out", type=Path)
    q.add_argument("--seed-hex", default="00"*32)
    q = sub.add_parser("calibrate"); q.add_argument("log", type=Path)
    q = sub.add_parser("validate"); q.add_argument("log", type=Path)
    args = p.parse_args()
    try:
        if args.mode == "run":
            if args.cycles <= 0 or args.reps <= 0 or len(bytes.fromhex(args.seed_hex)) != 32:
                raise ValueError("positive cycles/reps and exactly 32-byte seed required")
            run(args)
        elif args.mode == "calibrate":
            calibration(args.log)
        else:
            marks, work = parse_log(args.log)
            print(f"PROFILE_VALID marks={len(marks)} work_counts={len(work)}")
    except (ValueError, KeyError, IndexError, OSError, subprocess.SubprocessError) as e:
        print("PROFILE_FAILED:", e, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
