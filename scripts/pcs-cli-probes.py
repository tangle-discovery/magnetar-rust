#!/usr/bin/env python3
"""Fresh honest/adversarial CLI receipt with independent Fibonacci output check."""
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import subprocess
import time

root = Path(__file__).resolve().parents[1]
out = root / "target/pcs-cli-probes"
out.mkdir(parents=True, exist_ok=True)
seed = os.urandom(32)
(out/"seed.bin").write_bytes(seed)
elf = root/"guests/scale/bin/fibonacci-scale.e12.elf"
guest = root/"guests/bin/fibonacci.elf"
other = root/"guests/bin/stream-copy.elf"
receipt = {"seed_hex":seed.hex(), "seed_sha256":hashlib.sha256(seed).hexdigest(),
           "source_head":subprocess.check_output(["git","rev-parse","HEAD"],cwd=root,text=True).strip(),
           "commands":[],"hashes":{}}
for f in [elf,guest,other]+list((root/"target/release").glob("magnetar-*")):
    if f.is_file() and not f.name.endswith(".d"):
        receipt["hashes"][str(f.relative_to(root))]=hashlib.sha256(f.read_bytes()).hexdigest()

def run(name, binary, args, expect, cwd=root):
    cmd=[str(root/"target/release"/binary)]+[str(x) for x in args]
    c=resource.getrusage(resource.RUSAGE_CHILDREN)
    c0=c.ru_utime+c.ru_stime
    t=time.monotonic()
    p=subprocess.run(cmd,cwd=cwd,capture_output=True,text=True,timeout=180)
    wall=time.monotonic()-t
    c=resource.getrusage(resource.RUSAGE_CHILDREN)
    receipt["commands"].append(dict(name=name,argv=cmd,cwd=str(cwd),returncode=p.returncode,
        wall_s=wall,cpu_s=c.ru_utime+c.ru_stime-c0,stdout=p.stdout,stderr=p.stderr))
    assert (p.returncode==0)==expect,name

run("preprocess","magnetar-preprocess",["--program",guest,"--vk",out/"vk.bin"],True)
run("prove-fresh","magnetar-prove",["--program",guest,"--input",out/"seed.bin","--cycles",4096,
    "--proof",out/"proof.bin","--public",out/"public.json"],True)
public=json.loads((out/"public.json").read_text())
aa,b,c,d=[int.from_bytes(seed[i:i+8],"little") for i in range(0,32,8)]
x,y=b,c
for _ in range(16+(aa&31)): x,y=y,(x+y)&((1<<64)-1)
assert public["output"]==x.to_bytes(8,"little").hex()
receipt["public"]=public
receipt["independent_fibonacci_output_matches"]=True
assert (out/"vk.bin").stat().st_size<=4096
jail=out/"jail"
jail.mkdir(exist_ok=True)
for name in ["vk.bin","proof.bin","public.json"]: shutil.copyfile(out/name,jail/name)
run("program-absent-verify","magnetar-verify",["--vk","vk.bin","--proof","proof.bin",
    "--public","public.json","--cycles",4096],True,jail)
base=["--vk",out/"vk.bin","--cycles",4096,"--public",out/"public.json"]
proof=(out/"proof.bin").read_bytes()
receipt["proof_bytes"]=len(proof)
receipt["proof_sha256"]=hashlib.sha256(proof).hexdigest()
for i in [0,len(proof)//2,len(proof)-1]:
    bad=bytearray(proof); bad[i]^=1
    (out/"bad.bin").write_bytes(bad)
    run(f"flip-{i}","magnetar-verify",base+["--proof",out/"bad.bin"],False)
badpublic=dict(public); badpublic["output"]=(bytes([bytes.fromhex(public["output"])[0]^1])+bytes.fromhex(public["output"])[1:]).hex()
(out/"bad-public.json").write_text(json.dumps(badpublic))
run("wrong-output","magnetar-verify",["--vk",out/"vk.bin","--proof",out/"proof.bin",
    "--cycles",4096,"--public",out/"bad-public.json"],False)
run("other-preprocess","magnetar-preprocess",["--program",other,"--vk",out/"other-vk.bin"],True)
run("cross-key","magnetar-verify",["--vk",out/"other-vk.bin","--proof",out/"proof.bin",
    "--cycles",4096,"--public",out/"public.json"],False)
print(json.dumps(receipt,indent=2))
print("PCS_CLI_PROBES_OK")
