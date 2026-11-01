#!/usr/bin/env python3
"""Exact-source genuine execution ladder. All verdicts derive from native data.

Usage: python3 benches/verify-scale/e-routea.py --out /workspace/local-output
No program is passed to the verifier; each verify runs in an input-only cwd.
The cwd arrangement is evidence of the interface, not a filesystem jail.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import time

ROOT = Path(__file__).resolve().parents[2]
SEED = bytes.fromhex("cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2")

def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def shell(argv, **kw):
    return subprocess.check_output(argv, text=True, **kw).strip()

def execute(argv, prefix, *, cwd=ROOT, env=None):
    """Preserve argv, complete output, wall and wait4 process CPU/lifetime RSS."""
    prefix = Path(prefix)
    prefix.parent.mkdir(parents=True, exist_ok=True)
    start = time.monotonic()
    with prefix.with_suffix(".stdout").open("wb") as out, prefix.with_suffix(".stderr").open("wb") as err:
        child = subprocess.Popen(list(map(str, argv)), cwd=cwd, env=env, stdout=out, stderr=err)
        _, status, usage = os.wait4(child.pid, 0)
        child.returncode = os.waitstatus_to_exitcode(status)
    record = dict(argv=list(map(str, argv)), cwd=str(cwd), returncode=child.returncode,
                  wall_s=time.monotonic()-start, user_s=usage.ru_utime,
                  system_s=usage.ru_stime, peak_rss_kib=usage.ru_maxrss)
    prefix.with_suffix(".json").write_text(json.dumps(record, indent=2)+"\n")
    return record

def require_ok(record):
    if record["returncode"]:
        raise RuntimeError(f"native command failed: {record}")

def assessment(rows, commit):
    """Refuse missing/degraded cohorts, stale sources, padding and failed controls."""
    expected = [12, 14, 16, 18, 20]
    if [r["exponent"] for r in rows] != expected:
        raise ValueError("incomplete ladder")
    for r in rows:
        if r["source_commit"] != commit or not (2**(r["exponent"]-1) < r["retired"] <= r["requested"] == 2**r["exponent"]):
            raise ValueError("source or genuine retirement mismatch")
        if not math.isfinite(r["verify_ms"]) or r["verify_ms"] <= 0:
            raise ValueError("missing/nonfinite timing")
        rejections = r["rejections"]
        if not r["honest_accept"] or not r["output_matches_reference"] or not all(rejections.values()) or not {"output", "cross-key", "request"} <= rejections.keys() or not any(k.startswith("proof-") for k in rejections):
            raise ValueError("native control failure")
    verify_ratio = rows[-1]["verify_ms"] / rows[0]["verify_ms"]
    proof_ratios = [b["proof_bytes"] / a["proof_bytes"] for a, b in zip(rows, rows[1:])]
    actual_ratio = rows[-1]["retired"]/rows[0]["retired"]
    return dict(verify_ratio=verify_ratio, actual_retirement_ratio=actual_ratio,
                proof_ratios_4x_requested=proof_ratios,
                passes_requested_bars=verify_ratio <= 8 and max(proof_ratios) <= 2 and max(r["vk_bytes"] for r in rows) <= 4096,
                passes_genuine_256x_bars=actual_ratio >= 256 and verify_ratio <= 8 and max(proof_ratios) <= 2 and max(r["vk_bytes"] for r in rows) <= 4096,
                exact_commit=commit)

def self_test():
    rows = [dict(exponent=e, source_commit="test", retired=2**e-1, requested=2**e,
                 verify_ms=10, honest_accept=True, output_matches_reference=True,
                 rejections={"proof-0":True, "output":True, "cross-key":True, "request":True},
                 proof_bytes=1000, vk_bytes=155) for e in [12,14,16,18,20]]
    assert assessment(rows, "test")["passes_genuine_256x_bars"]
    degraded = [rows[:-1]]
    for field, value in [("verify_ms", float("nan")), ("retired", 12), ("source_commit", "stale"), ("honest_accept", False)]:
        copy = [dict(r) for r in rows]; copy[-1][field] = value; degraded.append(copy)
    for copy in degraded:
        try:
            assessment(copy, "test")
        except ValueError:
            continue
        raise AssertionError("degraded ruler input accepted")
    print("RULER CALIBRATION PASS: honest cohort accepted; five degraded cohorts refused")

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--points", nargs="+", type=int, default=[12,14,16,18,20])
    ap.add_argument("--rebuild-guests", action="store_true", help="calibrate production Fibonacci source against final native retired counts")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--production-commit", required=False, help="root source whose production bytes must match HEAD")
    ap.add_argument("--shape", choices=["fibonacci-scale", "memrotate-scale"], default="fibonacci-scale")
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    if a.out is None:
        ap.error("--out is required")
    out = a.out.resolve(); out.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, RUSTC_WRAPPER="", MAGNETAR_TIMING="1", MAGNETAR_PCS_PROFILE="1")
    env.pop("MAGNETAR_VERIFY_REPEAT", None)
    env["MAGNETAR_THREADS"] = "8"
    commit = shell(["git", "rev-parse", "HEAD"], cwd=ROOT)
    dirty = shell(["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT)
    if dirty:
        raise RuntimeError("commit the source before measuring: "+dirty)
    production = a.production_commit or commit
    diff = shell(["git", "diff", production, commit, "--", "crates", "Cargo.toml", "Cargo.lock", ".cargo", "vendor", "guests"], cwd=ROOT)
    if diff:
        raise RuntimeError("production source differs from the frozen root")
    # The binaries and inspector are frozen together; subsequent repo builds
    # cannot change a running cohort. Baseline crates are the inherited source.
    require_ok(execute(["cargo", "build", "--release", "--offline", "--locked"], out/"build", env=env))
    bin_dir = out/"bin"; bin_dir.mkdir(exist_ok=True)
    for name in ["magnetar-preprocess", "magnetar-prove", "magnetar-verify", "rvrun", "normalize"]:
        shutil.copy2(ROOT/"target/release"/name, bin_dir/name)
    deps = ROOT/"target/release/deps"
    cmd = ["rustc", "--edition=2021", "-O", "-C", "panic=abort", str(ROOT/"benches/verify-scale/e-routea.rs"), "-L", f"dependency={deps}"]
    for name in ["mprove", "mpcs", "marith"]:
        libs = list(deps.glob(f"lib{name}-*.rlib"))
        if len(libs) != 1:
            raise RuntimeError(f"expected exactly one {name} release library: {libs}")
        cmd += ["--extern", f"{name}={libs[0]}"]
    cmd += ["-o", str(bin_dir/"inspect")]
    require_ok(execute(cmd, out/"inspector-build", env=env))
    source_hashes = {str(p.relative_to(ROOT)):sha(p) for p in ROOT.rglob("*.rs") if "target" not in p.parts and ".git" not in p.parts}
    metadata = dict(source_commit=commit, production_commit=production, production_crates_tree=shell(["git", "rev-parse", "HEAD:crates"], cwd=ROOT), source_dirty=dirty, source_hashes=source_hashes,
                    shape=a.shape, binary_hashes={p.name:sha(p) for p in bin_dir.iterdir()}, seed_sha256=hashlib.sha256(SEED).hexdigest(),
                    cpu=shell(["lscpu"]), uname=shell(["uname", "-a"]), rustc=shell(["rustc", "-Vv"]),
                    cpu_max=Path("/sys/fs/cgroup/cpu.max").read_text(), memory_max=Path("/sys/fs/cgroup/memory.max").read_text(),
                    cpus_allowed=[s for s in Path("/proc/self/status").read_text().splitlines() if s.startswith("Cpus_allowed_list")],
                    environment={k:v for k,v in env.items() if k.startswith("MAGNETAR_") or k in ["RUSTFLAGS", "RUSTC_WRAPPER"]})
    (out/"cohort.json").write_text(json.dumps(metadata, indent=2)+"\n")
    guests = ROOT/"guests/scale/bin"
    if a.rebuild_guests:
        guests = out/"guests"; guests.mkdir(exist_ok=True)
        for e in a.points:
            # The optimizer changes the loop at different constant bounds.
            # Calibrate the FINAL compiled ELF, rather than extrapolating a
            # two-point fit from tiny loops to million-instruction execution.
            target = int(.9795 * 2**e) if e == 12 else int(.98 * 2**e)
            iters = max(1, target//5) if a.shape == "fibonacci-scale" else 1
            slope = 5.0
            previous = None
            for attempt in range(16):
                prefix = guests/f"build-e{e}-{attempt}"
                raw = guests/f"{a.shape}.e{e}.raw.elf"
                elf = guests/f"{a.shape}.e{e}.elf"
                cmd = ["rustc", "--edition=2021", "-C", "opt-level=3", "-C", "target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,+zbb,-zbb",
                       "-C", "panic=abort", "-C", "code-model=small", "--target", "riscv64imac-unknown-none-elf",
                       "-C", f"link-arg=-T{ROOT}/guests/link.ld", "-C", "link-arg=--build-id=none",
                       ROOT/f"guests/scale/src/{a.shape}/main.rs", "-o", raw]
                require_ok(execute(cmd, prefix, env=dict(env, SCALE_ITERS=str(iters))))
                require_ok(execute([bin_dir/"normalize", raw, elf], guests/f"normalize-e{e}-{attempt}", env=env))
                require_ok(execute([bin_dir/"rvrun", elf, SEED.hex(), "--cycles", 2**(e+1)], guests/f"calibrate-e{e}-{attempt}", env=env))
                count = int(re.search(r"cycles: (\d+)", (guests/f"calibrate-e{e}-{attempt}.stderr").read_text()).group(1))
                if previous and previous[0] != iters and previous[1] != count:
                    measured_slope = (count-previous[1])/(iters-previous[0])
                    if measured_slope > 0:
                        slope = measured_slope
                tolerance = 12 if a.shape == "fibonacci-scale" else max(12, math.ceil(slope)+2)
                if target-tolerance <= count <= target and count > 2**(e-1):
                    (guests/f"e{e}.json").write_text(json.dumps(dict(iterations=iters, retired=count, target=target, elf_sha256=sha(elf)), indent=2)+"\n")
                    break
                previous = (iters, count)
                delta = math.floor((target-count)/slope)
                if a.shape == "memrotate-scale" and attempt == 0:
                    delta = 1  # direct compiled second point, never an assumed loop cost
                if delta == 0:
                    delta = 1 if count < target else -1
                iters = max(1, iters + delta)
            else:
                raise RuntimeError("final ELF calibration did not converge")
    rows = []
    for exponent in a.points:
        rung = out/f"e{exponent}"; rung.mkdir(exist_ok=True)
        guest = guests/f"{a.shape}.e{exponent}.elf"
        (rung/"seed.bin").write_bytes(SEED)
        requested = 2**exponent
        require_ok(execute([bin_dir/"rvrun", guest, SEED.hex(), "--cycles", requested], rung/"reference", env=env))
        reference = (rung/"reference.stdout").read_text().strip()
        retired = int(re.search(r"cycles: (\d+)", (rung/"reference.stderr").read_text()).group(1))
        if not 2**(exponent-1) < retired <= requested:
            raise RuntimeError("not genuine execution in requested bucket")
        require_ok(execute([bin_dir/"magnetar-preprocess", "--program", guest, "--vk", rung/"vk.bin"], rung/"preprocess", env=env))
        require_ok(execute([bin_dir/"inspect", rung/"vk.bin", exponent, len(bytes.fromhex(reference))], rung/"geometry-before", env=env))
        print(f"e{exponent}: reference retired={retired}, starting prove", flush=True)
        prove = execute([bin_dir/"magnetar-prove", "--program", guest, "--input", rung/"seed.bin", "--cycles", requested,
                         "--proof", rung/"proof.bin", "--public", rung/"public.json"], rung/"prove", env=env)
        require_ok(prove)
        public = json.loads((rung/"public.json").read_text())
        require_ok(execute([bin_dir/"inspect", rung/"vk.bin", exponent, len(bytes.fromhex(reference)), rung/"proof.bin"], rung/"geometry-after", env=env))
        parsed = (rung/"geometry-after.stdout").read_text()
        proof_counts = re.search(r"proof\tretired=(\d+)\trequested=(\d+)\tlog_t=(\d+)", parsed)
        if tuple(map(int, proof_counts.groups()[:2])) != (retired, requested):
            raise RuntimeError("reference/proof header retirement mismatch")
        # This input-only directory contains no ELF. Native verifier interface
        # also has no --program flag; it can only receive the VK and instance.
        vf = [bin_dir/"magnetar-verify", "--vk", "vk.bin", "--cycles", str(requested), "--proof", "proof.bin", "--public", "public.json"]
        times = []
        for i in range(4):
            rec = execute(vf, rung/f"verify-{i}", cwd=rung, env=env); require_ok(rec)
            text = (rung/f"verify-{i}.stderr").read_text()
            native_ms = float(re.search(r"\[verify-warm\].*? ([0-9.]+) ms ACCEPT", text).group(1))
            if i:
                times.append(native_ms)
        rejects = {}
        proof = bytearray((rung/"proof.bin").read_bytes())
        # Interior, header and tail controls remain independent native calls.
        for pos in sorted(set([0, len(proof)//2, len(proof)-1])):
            modified = proof.copy(); modified[pos] ^= 1
            (rung/"bad-proof.bin").write_bytes(modified)
            args = vf.copy(); args[args.index("proof.bin")] = "bad-proof.bin"
            rec = execute(args, rung/f"reject-proof-{pos}", cwd=rung, env=env)
            rejects[f"proof-{pos}"] = rec["returncode"] != 0
        wrong = dict(public); v = bytearray.fromhex(wrong["output"]); v[0] ^= 1; wrong["output"] = v.hex()
        (rung/"bad-public.json").write_text(json.dumps(wrong))
        args = vf.copy(); args[args.index("public.json")] = "bad-public.json"
        rejects["output"] = execute(args, rung/"reject-output", cwd=rung, env=env)["returncode"] != 0
        require_ok(execute([bin_dir/"magnetar-preprocess", "--program", ROOT/"guests/hot-cell-increment.elf", "--vk", rung/"other-vk.bin"], rung/"other-key", env=env))
        args = vf.copy(); args[args.index("vk.bin")] = "other-vk.bin"
        rejects["cross-key"] = execute(args, rung/"reject-key", cwd=rung, env=env)["returncode"] != 0
        args = vf.copy(); args[args.index(str(requested))] = str(requested+1)
        rejects["request"] = execute(args, rung/"reject-request", cwd=rung, env=env)["returncode"] != 0
        row = dict(exponent=exponent, source_commit=commit, requested=requested, retired=retired,
                   proof_log_t=int(proof_counts.group(3)), guest_sha256=sha(guest), input_sha256=sha(rung/"seed.bin"),
                   proof_sha256=sha(rung/"proof.bin"), vk_sha256=sha(rung/"vk.bin"), public_sha256=sha(rung/"public.json"),
                   proof_bytes=len(proof), vk_bytes=(rung/"vk.bin").stat().st_size, prove=prove,
                   verify_ms=statistics.median(times), verify_samples_ms=times, honest_accept=True,
                   output_matches_reference=public["output"] == reference, rejections=rejects)
        rows.append(row); (rung/"row.json").write_text(json.dumps(row, indent=2)+"\n")
        (out/"rows.json").write_text(json.dumps(rows, indent=2)+"\n")
        print(json.dumps(row), flush=True)
    if a.points == [12,14,16,18,20]:
        result = assessment(rows, commit)
        (out/"assessment.json").write_text(json.dumps(result, indent=2)+"\n")
        print("e12_verify_ms | e20_verify_ms | ratio | exact_commit")
        print(f"{rows[0]['verify_ms']} | {rows[-1]['verify_ms']} | {result['verify_ratio']} | {commit}")
        print(json.dumps(result))
    else:
        print("PARTIAL LADDER: no endpoint growth claim")

if __name__ == "__main__":
    main()
