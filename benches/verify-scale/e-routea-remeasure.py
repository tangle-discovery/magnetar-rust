#!/usr/bin/env python3
"""Remeasure frozen RouteA native proofs without re-proving or changing source.

Run once all ladder rungs and required Cargo tests finish. Wall and CPU times
are separate quantities. This script never substitutes CPU for the wall bar.
"""
import argparse
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import re
import statistics

spec = importlib.util.spec_from_file_location("routea", Path(__file__).with_name("e-routea.py"))
routea = importlib.util.module_from_spec(spec)
spec.loader.exec_module(routea)

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("cohort", type=Path)
    ap.add_argument("--readbarrier", type=Path, help="Linux Landlock helper for program-free native controls")
    options = ap.parse_args()
    cohort = options.cohort.resolve()
    meta = json.loads((cohort/"cohort.json").read_text())
    rows = json.loads((cohort/"rows.json").read_text())
    routea.assessment(rows, meta["source_commit"])
    uname=routea.shell(["uname","-a"])
    if uname!=meta["uname"] or Path("/sys/fs/cgroup/cpu.max").read_text()!=meta["cpu_max"]:
        raise RuntimeError("host or CPU quota differs from the frozen cohort")
    for name, value in meta["binary_hashes"].items():
        if routea.sha(cohort/"bin"/name) != value:
            raise RuntimeError(f"frozen binary changed: {name}")
    env = {k:v for k,v in os.environ.items() if not k.startswith("MAGNETAR_")}
    env["MAGNETAR_THREADS"] = "8"
    processes=routea.shell(["ps","-eo","pid,comm,pcpu,rss"])
    for line in processes.splitlines()[1:]:
        fields=line.split()
        if len(fields)>1 and (fields[1] in ["magnetar-prove","cargo","rustc"] or fields[1].startswith(("mpcs-","mprove-"))):
            raise RuntimeError("wait for build/proof/test processes before matched timing: "+line)
    report = {"started_utc":datetime.now(timezone.utc).isoformat(),"container_processes_before":processes,"source_commit":meta["source_commit"], "instrument_commit":routea.shell(["git","rev-parse","HEAD"],cwd=routea.ROOT),
              "cpu":routea.shell(["lscpu"]), "uname":uname, "cpu_max":Path("/sys/fs/cgroup/cpu.max").read_text(),
              "memory_max":Path("/sys/fs/cgroup/memory.max").read_text(), "cpu_stat_before":Path("/sys/fs/cgroup/cpu.stat").read_text(),
              "cpu_pressure_before":Path("/proc/pressure/cpu").read_text(), "rows":[]}
    if options.readbarrier:
        options.readbarrier = options.readbarrier.resolve()
        report["readbarrier_sha256"] = routea.sha(options.readbarrier)
    for row in rows:
        rung = cohort/f"e{row['exponent']}"
        for file, key in [("proof.bin","proof_sha256"),("vk.bin","vk_sha256"),("public.json","public_sha256"),("seed.bin","input_sha256")]:
            if routea.sha(rung/file) != row[key]:
                raise RuntimeError("statement/proof changed since native controls")
        vf = [cohort/"bin/magnetar-verify", "--vk", "vk.bin", "--cycles", str(row["requested"]), "--proof", "proof.bin", "--public", "public.json"]
        process=[]
        for i in range(5):
            rec=routea.execute(vf,rung/f"matched-cold-{i}",cwd=rung,env=env)
            routea.require_ok(rec); process.append(rec)
        rec=routea.execute(vf,rung/"matched-warm",cwd=rung,env=dict(env,MAGNETAR_VERIFY_REPEAT="7"))
        routea.require_ok(rec)
        stderr=(rung/"matched-warm.stderr").read_text()
        warm=[float(v) for v in re.findall(r"\[verify-warm\].*? ([0-9.]+) ms ACCEPT",stderr)]
        if len(warm)!=7: raise RuntimeError("incomplete warm sample")
        public=json.loads((rung/"public.json").read_text())
        # Cross-key control with a matching public program identity gets past
        # the CLI's early identity check and exercises the cryptographic core.
        public["program"]=routea.sha(routea.ROOT/"guests/hot-cell-increment.elf")
        (rung/"other-program-public.json").write_text(json.dumps(public))
        args=vf.copy(); args[args.index("vk.bin")]="other-vk.bin"; args[args.index("public.json")]="other-program-public.json"
        cross=routea.execute(args,rung/"reject-cross-key-core",cwd=rung,env=env)
        if cross["returncode"]==0: raise RuntimeError("cross-key cryptographic core accepted")
        result=dict(exponent=row["exponent"],retired=row["retired"],requested=row["requested"],
                    verify_warm_samples_ms=warm,verify_warm_ms=statistics.median(warm[1:]),
                    verify_cli_samples_ms=[r["wall_s"]*1000 for r in process],
                    verify_cli_ms=statistics.median(r["wall_s"]*1000 for r in process),
                    verify_core_samples_ms=[(r["user_s"]+r["system_s"])*1000 for r in process],
                    verify_core_ms=statistics.median((r["user_s"]+r["system_s"])*1000 for r in process),
                    peak_rss_kib=max(r["peak_rss_kib"] for r in process),
                    cross_key_core_rejected=True)
        if options.readbarrier:
            guest = row["prove"]["argv"][row["prove"]["argv"].index("--program")+1]
            controls = {}
            def restricted(label, command, accept=False):
                rec = routea.execute([options.readbarrier, guest] + command, rung/("barrier-"+label), cwd=rung, env=env)
                stderr = (rung/("barrier-"+label+".stderr")).read_text()
                if "PROGRAM_READ_DENIED" not in stderr or rec["returncode"] == 125:
                    raise RuntimeError("program-free restriction did not execute: "+label)
                if (rec["returncode"] == 0) != accept:
                    raise RuntimeError("program-free control failed: "+label)
                controls[label] = rec
            calibration = routea.execute([options.readbarrier, rung/"vk.bin"] + vf, rung/"barrier-calibration", cwd=rung, env=env)
            if calibration["returncode"] != 125 or "guest readable inside barrier" not in (rung/"barrier-calibration.stderr").read_text():
                raise RuntimeError("read barrier failed its deliberately readable-path control")
            result["readbarrier_calibration"] = calibration
            restricted("honest", vf, accept=True)
            data = bytearray((rung/"proof.bin").read_bytes())
            magic = data.index(b"A1R25601")
            blocks = int.from_bytes(data[magic+12:magic+16], "little")
            positions = sorted(set([0, len(data)//2, len(data)-1,
                magic+32, magic+64, magic+48+32*blocks+16,
                *[magic+48+32*blocks+160*row["proof_log_t"]+16+32*i for i in range(4)]]))
            for pos in positions:
                bad = data.copy(); bad[pos] ^= 1
                (rung/"barrier-bad-proof.bin").write_bytes(bad)
                command = vf.copy(); command[command.index("proof.bin")] = "barrier-bad-proof.bin"
                restricted("proof-"+str(pos), command)
            public = json.loads((rung/"public.json").read_text())
            for field in ["input", "output"]:
                bad = dict(public); value=bytearray.fromhex(bad[field]); value[0] ^= 1; bad[field]=value.hex()
                (rung/("barrier-bad-"+field+".json")).write_text(json.dumps(bad))
                command=vf.copy(); command[command.index("public.json")]="barrier-bad-"+field+".json"
                restricted(field, command)
            command=vf.copy(); command[command.index("vk.bin")]="other-vk.bin"
            restricted("key", command)
            command[command.index("public.json")]="other-program-public.json"
            restricted("key-core", command)
            command=vf.copy(); command[command.index(str(row["requested"]))]=str(row["requested"]+1)
            restricted("request", command)
            result["program_free_controls"] = controls
        report["rows"].append(result)
    first,last=report["rows"][0],report["rows"][-1]
    report["warm_growth"]=last["verify_warm_ms"]/first["verify_warm_ms"]
    report["cli_wall_growth"]=last["verify_cli_ms"]/first["verify_cli_ms"]
    report["core_time_growth"]=last["verify_core_ms"]/first["verify_core_ms"]
    report["actual_retirement_ratio"]=last["retired"]/first["retired"]
    report["ended_utc"]=datetime.now(timezone.utc).isoformat()
    report["container_processes_after"]=routea.shell(["ps","-eo","pid,comm,pcpu,rss"])
    report["cpu_stat_after"]=Path("/sys/fs/cgroup/cpu.stat").read_text()
    report["cpu_pressure_after"]=Path("/proc/pressure/cpu").read_text()
    report["passes_timing_and_retirement_bars"]=max(report["warm_growth"],report["cli_wall_growth"])<=8 and report["actual_retirement_ratio"]>=256
    (cohort/"matched-verification.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))

if __name__=="__main__": main()
