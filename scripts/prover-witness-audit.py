#!/usr/bin/env python3
"""Native CLI audit. No protocol or instrumentation edits; receipts are JSON.

Run after the exact offline release build. --pilot is a small-guest semantics
probe; --battery covers all manifest guests and four true-trace shapes at
e12/e14. Commands, bytes, seed, headers, output comparisons and wait4 usage
are retained. A clean cwd with just vk/proof/public is not an OS filesystem jail.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import struct
import subprocess
import time


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def save(path, obj):
    Path(path).write_text(json.dumps(obj, indent=2) + "\n")


class Audit:
    def __init__(self, repo, out, timeout):
        self.repo, self.out, self.timeout = repo.resolve(), out.resolve(), timeout
        self.bin = self.repo / "target/release"
        self.out.mkdir(parents=True, exist_ok=True)
        self.commands = []
        self.rows = []
        self.failures = []

    def run(self, name, argv, cwd=None, reject=False):
        logs = self.out / "logs"
        logs.mkdir(exist_ok=True)
        start = time.monotonic()
        env = dict(os.environ)
        # Existing diagnostic marks only; proof algorithms/parameters unchanged.
        if "magnetar-prove" in str(argv[0]):
            env.update(MAGNETAR_TIMING="1", MAGNETAR_RSS="1")
        with (logs / (name + ".stdout")).open("wb") as so, (logs / (name + ".stderr")).open("wb") as se:
            p = subprocess.Popen(list(map(str, argv)), cwd=cwd or self.repo,
                                 stdout=so, stderr=se, env=env, start_new_session=True)
            max_threads = max_rss = 0
            killed = False
            while True:
                pid, status, usage = os.wait4(p.pid, os.WNOHANG)
                if pid:
                    break
                try:
                    txt = Path(f"/proc/{p.pid}/status").read_text()
                    m = re.search(r"^Threads:\s+(\d+)", txt, re.M)
                    if m:
                        max_threads = max(max_threads, int(m[1]))
                    m = re.search(r"^VmRSS:\s+(\d+)", txt, re.M)
                    if m:
                        max_rss = max(max_rss, int(m[1]))
                except FileNotFoundError:
                    pass
                if time.monotonic() - start > self.timeout and not killed:
                    os.killpg(p.pid, signal.SIGKILL)
                    killed = True
                time.sleep(0.01)
            rc = os.waitstatus_to_exitcode(status)
            p.returncode = rc
        row = dict(name=name, argv=list(map(str, argv)), cwd=str(cwd or self.repo),
                   exit=rc, timeout=killed, wall_s=time.monotonic()-start,
                   user_s=usage.ru_utime, system_s=usage.ru_stime,
                   maxrss_kib=usage.ru_maxrss, sampled_rss_kib=max_rss,
                   sampled_threads=max_threads, reject_expected=reject,
                   stdout_sha256=sha(logs/(name+".stdout")),
                   stderr_sha256=sha(logs/(name+".stderr")))
        self.commands.append(row)
        save(self.out/"commands.json", self.commands)
        ok = rc > 0 if reject else rc == 0
        # A signal/timeout is never evidence of protocol rejection.
        if not ok or killed:
            self.failures.append(name)
        return row

    def case(self, label, guest, cycles, seed, flips=True, true_trace=False):
        d = self.out/label
        d.mkdir(exist_ok=True)
        (d/"seed.bin").write_bytes(seed)
        seedhex = seed.hex()
        guest = self.repo/guest
        rd = self.run(label+"-rvrun", [self.bin/"rvrun", guest, seedhex, "--cycles", 1<<24])
        rlog = (self.out/"logs"/(label+"-rvrun.stderr")).read_text()
        m = re.search(r"cycles: (\d+)", rlog)
        retired = int(m[1]) if m else None
        expected = (self.out/"logs"/(label+"-rvrun.stdout")).read_text().strip()
        work = None
        if (self.bin/"workload-witness-audit").exists():
            self.run(label+"-work", [self.bin/"workload-witness-audit", guest, seedhex, cycles])
            work = json.loads((self.out/"logs"/(label+"-work.stdout")).read_text())
        pp = self.run(label+"-preprocess", [self.bin/"magnetar-preprocess", "--program", guest, "--vk", d/"vk.bin"])
        pr = self.run(label+"-prove", [self.bin/"magnetar-prove", "--program", guest, "--input", d/"seed.bin",
                      "--cycles", cycles, "--proof", d/"proof.bin", "--public", d/"public.json"])
        row = dict(case=label, guest=str(guest.relative_to(self.repo)), guest_sha256=sha(guest),
                   seed_hex=seedhex, seed_sha256=sha(d/"seed.bin"), requested_cycles=cycles,
                   rvrun_retired=retired, work=work, true_trace_requested=true_trace,
                   prove=pr, preprocess=pp)
        if (d/"vk.bin").exists():
            row.update(vk_bytes=(d/"vk.bin").stat().st_size, vk_sha256=sha(d/"vk.bin"))
            if row["vk_bytes"] >= 4096:
                self.failures.append(label+"-vk-cap")
        if pr["exit"] == 0:
            b = (d/"proof.bin").read_bytes()
            logt, hdr_retired = struct.unpack_from("<II", b, 8)
            pub = json.loads((d/"public.json").read_text())
            row.update(proof_bytes=len(b), proof_sha256=sha(d/"proof.bin"),
                       public_sha256=sha(d/"public.json"), log2_t=logt,
                       padded_T=1<<logt, header_retired=hdr_retired,
                       output_bytes=len(pub["output"])//2, rvrun_output_matches=pub["output"]==expected)
            if hdr_retired != retired or pub["output"] != expected:
                self.failures.append(label+"-rvrun-comparison")
            if true_trace and not cycles//2 < retired <= cycles:
                self.failures.append(label+"-retired-bucket")
            if work and (work["padded_T"] != 1<<logt or work["retired"] != hdr_retired):
                self.failures.append(label+"-work-header")
            jail = d/"verify-cwd"
            jail.mkdir(exist_ok=True)
            for file in ["vk.bin", "proof.bin", "public.json"]:
                shutil.copy2(d/file, jail/file)
            verify = [self.bin/"magnetar-verify", "--vk", "vk.bin", "--cycles", cycles,
                      "--proof", "proof.bin", "--public", "public.json"]
            vf = self.run(label+"-verify", verify, cwd=jail)
            row["verify"] = vf
            if flips:
                positions = sorted(set([0, len(b)-1, 8, 12] + [i*len(b)//16 for i in range(16)]))
                outcomes=[]
                for pos in positions:
                    changed = bytearray(b)
                    changed[pos] ^= 1
                    (jail/"flip.bin").write_bytes(changed)
                    v = list(verify); v[v.index("--proof")+1] = "flip.bin"
                    result=self.run(label+f"-flip-{pos}", v, cwd=jail, reject=True)
                    outcomes.append(dict(position=pos, mutated_sha256=sha(jail/"flip.bin"), exit=result["exit"]))
                row["flips"] = outcomes
                bad = dict(pub)
                out = bytearray.fromhex(pub["output"])
                if out:
                    out[0] ^= 1
                else:
                    out = bytearray(b"\x01")
                bad["output"] = out.hex()
                save(jail/"public.bad.json", bad)
                v = list(verify); v[v.index("--public")+1] = "public.bad.json"
                row["wrong_output"] = self.run(label+"-wrong-output", v, cwd=jail, reject=True)
                # Fresh key from another genuine ELF, without input supplied.
                other = self.repo/("guests/hot-cell-increment.elf" if guest.name != "hot-cell-increment.elf" else "guests/fibonacci.elf")
                self.run(label+"-cross-preprocess", [self.bin/"magnetar-preprocess", "--program", other, "--vk", jail/"vk.other.bin"])
                v = list(verify); v[v.index("--vk")+1] = "vk.other.bin"
                row["cross_key"] = self.run(label+"-cross-key", v, cwd=jail, reject=True)
        self.rows.append(row)
        self.finish()
        print(json.dumps({k:row.get(k) for k in ["case","requested_cycles","rvrun_retired","padded_T","proof_bytes"]}), flush=True)

    def finish(self):
        save(self.out/"summary.json", dict(rows=self.rows, failures=self.failures))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--pilot", action="store_true")
    p.add_argument("--battery", action="store_true")
    p.add_argument("--timeout", type=int, default=1800)
    p.add_argument("--master-seed-hex", help="Replay the recorded 32-byte master seed")
    args = p.parse_args()
    a = Audit(args.repo,args.out,args.timeout)
    master = bytes.fromhex(args.master_seed_hex) if args.master_seed_hex else os.urandom(32)
    if len(master) != 32:
        p.error("master seed must be exactly 32 bytes")
    (a.out/"master-seed.bin").write_bytes(master)
    save(a.out/"binding.json", dict(source=subprocess.check_output(["git","rev-parse","HEAD"],cwd=a.repo,text=True).strip(),
         tree=subprocess.check_output(["git","rev-parse","HEAD^{tree}"],cwd=a.repo,text=True).strip(),
         script_sha256=sha(__file__), master_seed_hex=master.hex(),
         binaries={f:sha(a.bin/f) for f in ["magnetar-preprocess","magnetar-prove","magnetar-verify","rvrun"]}))
    if args.pilot:
        seed = bytes(32)
        for c in [64,4096,16384,1048576]:
            a.case("fibonacci-flag-"+str(c),"guests/fibonacci.elf",c,seed,flips=(c==4096))
        # All positive verify flags on the very same proof, including the
        # advertised million-cycle flag; 0 must be refused by flag validation.
        d=a.out/"fibonacci-flag-4096"
        for c in [1,64,4096,1048576,0]:
            a.run("verify-flag-"+str(c),[a.bin/"magnetar-verify","--vk",d/"vk.bin","--cycles",c,"--proof",d/"proof.bin","--public",d/"public.json"],reject=(c==0))
    if args.battery:
        guests=json.loads((a.repo/"magnetar.json").read_text())["guests"]
        for name, guest in guests.items():
            seed=hashlib.sha256(master+name.encode()).digest()
            a.case("manifest-"+name,guest,4096,seed)
        for k in [12,14]:
            for shape in ["fibonacci-scale","memrotate-scale","branchy-scale","tapeflood-scale"]:
                label=f"{shape}-e{k}"
                seed=hashlib.sha256(master+label.encode()).digest()
                a.case(label,f"guests/scale/bin/{shape}.e{k}.elf",1<<k,seed,true_trace=True)
    a.finish()
    print(f"AUDIT cases={len(a.rows)} failures={len(a.failures)}")
    return int(bool(a.failures))


if __name__=="__main__":
    raise SystemExit(main())
