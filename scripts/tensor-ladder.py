#!/usr/bin/env python3
"""Native same-host tensor ladder; every result retains its raw child receipt.

One cache-warmup + three separate CLI processes per rung. CPU is wait4 user
+system CPU, never inferred from wall. Profiled runs are separate observations.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import statistics
import struct
import subprocess
import time

SEED = "8d0b4da9f1812d8ccfcbd85524b5f45412350140e2f0a74319f7c735957f53ec"


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def command(argv, cwd, log, env):
    """wait4 is per child: RSS cannot leak from a previously reaped prover."""
    before = Path("/sys/fs/cgroup/cpu.stat").read_text()
    start = time.monotonic_ns()
    with open(log, "wb") as output:
        p = subprocess.Popen(argv, cwd=cwd, env=env, stdout=output, stderr=output)
        Path(str(log)+".started.json").write_text(json.dumps({
            "argv":[str(x) for x in argv],"cwd":str(cwd),"pid":p.pid,
            "utc":time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),
            "state":"RUNNING; outcome UNKNOWN until wait4 receipt"},indent=2)+"\n")
        pid, status, usage = os.wait4(p.pid, 0)
        p.returncode = os.waitstatus_to_exitcode(status)
    result = {"argv": [str(x) for x in argv], "cwd": str(cwd), "pid": pid,
              "exit": p.returncode, "wall_ms": (time.monotonic_ns()-start)/1e6,
              "cpu_ms": (usage.ru_utime+usage.ru_stime)*1000,
              "user_ms": usage.ru_utime*1000, "system_ms": usage.ru_stime*1000,
              "process_peak_rss_B": usage.ru_maxrss*1024,
              "cgroup_cpu_before": before,
              "cgroup_cpu_after": Path("/sys/fs/cgroup/cpu.stat").read_text(),
              "log": str(log), "log_sha256": sha(log)}
    Path(str(log)+".json").write_text(json.dumps(result, indent=2)+"\n")
    return result


def check_samples(samples):
    if len(samples) < 4:
        raise ValueError("one warmup and three measured samples required")
    for s in samples:
        if s["exit"] != 0:
            raise ValueError("honest verification failed")
        for key in ["wall_ms", "cpu_ms"]:
            value = s[key]
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
                raise ValueError("missing, blank, nonfinite or nonpositive timing")
    return {"median_verify_ms": statistics.median(s["wall_ms"] for s in samples[1:]),
            "cpu_ms": statistics.median(s["cpu_ms"] for s in samples[1:])}


def calibrate_reader():
    good = [{"exit": 0, "wall_ms": 2.0, "cpu_ms": 1.0} for _ in range(4)]
    assert check_samples(good)["median_verify_ms"] == 2.0
    bads = [good[:3], [{**s, "cpu_ms": float("nan")} for s in good],
            [{**s, "wall_ms": ""} for s in good], [{**s, "exit": 1} for s in good],
            [{k: v for k,v in s.items() if k != "cpu_ms"} for s in good]]
    for bad in bads:
        try:
            check_samples(bad)
        except (ValueError, KeyError):
            pass
        else:
            raise AssertionError("reader accepted degraded evidence")
    print("TENSOR_READER_CANARIES_PASS good + missing/NaN/blank/short/rejected", flush=True)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--source", required=True)
    a.add_argument("--commit", required=True)
    a.add_argument("--source-repo", type=Path, required=True)
    a.add_argument("--elf-dir", type=Path)
    a.add_argument("--bin-dir", type=Path, required=True)
    a.add_argument("--prover-bin-dir", type=Path)
    a.add_argument("--profile-bin-dir", type=Path)
    a.add_argument("--out", type=Path, required=True)
    a.add_argument("--points", nargs="+", type=int, default=list(range(12,21)))
    a.add_argument("--reuse", action="store_true")
    args = a.parse_args()
    calibrate_reader()
    repo, out = args.source_repo.resolve(), args.out.resolve()
    bins = args.bin_dir.resolve()
    producer = (args.prover_bin_dir or bins).resolve()
    profile = args.profile_bin_dir.resolve() if args.profile_bin_dir else None
    out.mkdir(parents=True, exist_ok=True)
    previous = json.loads((out/"receipt.json").read_text()) if (out/"receipt.json").exists() else {}
    old_rungs = {r["k"]:r for r in previous.get("rungs",[])}
    env = dict(os.environ, MAGNETAR_THREADS="4", RAYON_NUM_THREADS="4")
    for key in ["MAGNETAR_TIMING", "MAGNETAR_TENSOR_PROFILE", "MAGNETAR_VERIFY_REPEAT"]:
        env.pop(key, None)
    config = {"source": args.source, "commit": args.commit,
              "source_repo": str(repo), "affinity": "0-3", "threads": 4,
              "seed_hex": SEED, "compiler_flags": "Cargo release opt-level=3,lto=thin,codegen-units=4,panic=abort; RUSTFLAGS unset",
              "cpu_quota": Path("/sys/fs/cgroup/cpu.max").read_text(),
              "effective_cpuset": Path("/sys/fs/cgroup/cpuset.cpus.effective").read_text(),
              "binaries": {}, "rungs": []}
    head = subprocess.check_output(["git","rev-parse","HEAD"],cwd=repo,text=True).strip()
    patch = subprocess.check_output(["git","diff","HEAD","--binary"],cwd=repo)
    config["producer_source"] = {"head":head,"dirty_patch_sha256":hashlib.sha256(patch).hexdigest(),
        "manifest_sha256":sha(repo/"Cargo.toml"),"lock_sha256":sha(repo/"Cargo.lock")}
    (out/"producer.patch").write_bytes(patch)
    module = repo/"crates/mpcs/src/tensor_prof.rs"
    if module.exists():
        config["producer_source"]["tensor_prof_sha256"] = sha(module)
        shutil.copyfile(module,out/"tensor_prof.rs")
    for role, directory in [("baseline",bins), ("producer",producer), ("profile",profile)]:
        if directory is None:
            continue
        for name in ["magnetar-preprocess", "magnetar-prove", "magnetar-verify"]:
            path = directory/name
            raw = path.read_bytes()
            assert raw[:4] == b"\x7fELF" and struct.unpack_from("<H",raw,18)[0] == 62
            config["binaries"][role+"/"+name] = {"path": str(path), "sha256": sha(path)}
    def run(binary, flags, jail, label, profiling=False):
        cmd = ["taskset", "-c", "0-3", str(binary), *map(str,flags)]
        e = dict(env)
        if profiling:
            e.update(MAGNETAR_TENSOR_PROFILE="1", MAGNETAR_TIMING="1")
        return command(cmd, jail, jail/(label+".log"), e)
    for k in args.points:
        d = out/f"e{k}"
        d.mkdir(exist_ok=True)
        row = {"requested_cycles": 1 << k, "k": k, "status": "UNKNOWN"}
        config["rungs"].append(row)
        def save():
            (out/"receipt.json").write_text(json.dumps(config, indent=2)+"\n")
        save()
        elf = (args.elf_dir.resolve() if args.elf_dir else repo/"guests/scale/bin")/f"fibonacci-scale.e{k}.elf"
        if not elf.exists():
            row["blocker"] = "missing ELF "+str(elf)
            save()
            continue
        row["elf"] = {"path": str(elf), "sha256": sha(elf)}
        seed = d/"seed.bin"
        seed.write_bytes(bytes.fromhex(SEED))
        if (d/"proof.bin").exists():
            old = old_rungs.get(k)
            assert old and old.get("artifacts"), "existing artifact lacks a bound receipt"
            for name, info in old["artifacts"].items():
                assert sha(d/name) == info["sha256"], "artifact changed since prior receipt"
            assert old["elf"]["sha256"] == sha(elf), "ELF changed since prior receipt"
            for key in ["preprocess","prove","producer_origin"]:
                if key in old:
                    row[key] = old[key]
        if not (d/"proof.bin").exists() and args.reuse:
            for old in [repo/f"benches/verify-scale/e{k}", repo/f"benches/verify-scale/fibonacci-scale/e{k}"]:
                if (old/"seed.bin").exists() and (old/"seed.bin").read_bytes() == seed.read_bytes():
                    for name in ["vk.bin", "proof.bin", "public.json"]:
                        shutil.copyfile(old/name, d/name)
                    row["producer_origin"] = {"imported_from": str(old), "producer_commit": "UNKNOWN"}
                    break
        if not (d/"proof.bin").exists():
            pp = run(producer/"magnetar-preprocess", ["--program",elf,"--vk",d/"vk.bin"],d,"preprocess")
            row["preprocess"] = pp
            if pp["exit"]:
                row["blocker"] = "preprocess failed"
                save()
                continue
            pr = run(producer/"magnetar-prove", ["--program",elf,"--input",seed,"--cycles",1<<k,
                     "--proof",d/"proof.bin","--public",d/"public.json"],d,"prove",profile is not None)
            row["prove"] = pr
            if pr["exit"]:
                row["blocker"] = "prove failed"
                save()
                continue
        assert (d/"vk.bin").stat().st_size <= 4096
        proof = (d/"proof.bin").read_bytes()
        assert proof[:4] == b"MAGP"
        row.update(actual_log2T=struct.unpack_from("<I",proof,8)[0], retired=struct.unpack_from("<I",proof,12)[0],proof_B=len(proof))
        row["artifacts"] = {n: {"sha256":sha(d/n),"bytes":(d/n).stat().st_size} for n in ["seed.bin","vk.bin","proof.bin","public.json"]}
        # Only these files and logs are in cwd; the verifier is given no ELF.
        flags = ["--vk","vk.bin","--cycles",1<<k,"--proof","proof.bin","--public","public.json"]
        samples = [run(bins/"magnetar-verify",flags,d,f"verify-{i}") for i in range(4)]
        row["verify_samples"] = samples
        try:
            row.update(check_samples(samples))
        except ValueError as e:
            row["blocker"] = str(e)
            save()
            raise
        row["honest"] = "ACCEPT"
        rejects = []
        def reject(extra,label):
            r = run(bins/"magnetar-verify",extra,d,label)
            if r["exit"] != 1 or "REJECT" not in Path(r["log"]).read_text():
                raise ValueError("rejection probe did not explicitly reject: "+label)
            rejects.append(r)
        # Same byte-flip position set as scripts/selfcheck.sh, plus truncation.
        for pos in range(0,len(proof),max(1,len(proof)//16)):
            bad = bytearray(proof); bad[pos] ^= 1
            (d/"mutant.bin").write_bytes(bad)
            reject(["--vk","vk.bin","--cycles",1<<k,"--proof","mutant.bin","--public","public.json"],f"flip-{pos}")
        (d/"mutant.bin").write_bytes(proof[:-1])
        reject(["--vk","vk.bin","--cycles",1<<k,"--proof","mutant.bin","--public","public.json"],"truncate")
        public = json.loads((d/"public.json").read_text())
        assert public["input"] == SEED, "public input differs from bound seed"
        output = bytearray.fromhex(public["output"])
        assert output, "wrong-output probe needs nonempty output"
        output[0] ^= 1; public["output"] = output.hex()
        (d/"wrong-public.json").write_text(json.dumps(public))
        reject(["--vk","vk.bin","--cycles",1<<k,"--proof","proof.bin","--public","wrong-public.json"],"wrong-output")
        cross = repo/"guests/hot-cell-increment.elf"
        pp = run(bins/"magnetar-preprocess",["--program",cross,"--vk",d/"cross-vk.bin"],d,"cross-preprocess")
        assert pp["exit"] == 0 and (d/"cross-vk.bin").read_bytes() != (d/"vk.bin").read_bytes()
        row["cross_elf_sha256"] = sha(cross)
        reject(["--vk","cross-vk.bin","--cycles",1<<k,"--proof","proof.bin","--public","public.json"],"cross-key")
        row["rejection_probes"] = rejects
        row["rejection"] = f"{len(rejects)}/{len(rejects)} REJECT"
        if profile:
            profile_env = dict(env,MAGNETAR_TENSOR_PROFILE="1",MAGNETAR_VERIFY_REPEAT="4")
            row["profile"] = command(["taskset","-c","0-3",str(profile/"magnetar-verify"),*map(str,flags)],d,d/"profile.log",profile_env)
            assert row["profile"]["exit"] == 0
        row["status"] = "MEASURED"
        save()
        print(f"TENSOR_RUNG {args.source} e{k} {row['median_verify_ms']:.6f}ms cpu={row['cpu_ms']:.6f}ms proof={len(proof)} {row['rejection']}",flush=True)
    print("TENSOR_LADDER_FINISHED "+str(out/"receipt.json"),flush=True)


if __name__ == "__main__":
    main()
