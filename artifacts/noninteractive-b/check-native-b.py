#!/usr/bin/env python3
"""Run genuine source-native controls, bind them to the constructive evidence."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/"artifacts/noninteractive-b"
cargo=shutil.which("cargo") or "/home/agent/.cargo/bin/cargo"
env=dict(os.environ)
env.pop("RUSTC_WRAPPER",None)
env["PATH"]=str(Path(cargo).parent)+os.pathsep+env.get("PATH","")
rows=[]
jobs=[
    ("release-build",["build","--release","--offline","--locked"],None),
    ("extractor",["test","--release","--offline","--locked","-p","mpcs","--test","noninteractive_extractor_b","--","--nocapture"],8),
    ("transcript",["test","--release","--offline","--locked","-p","mhash","--lib","transcript","--","--nocapture"],13),
    ("pcs-honest",["test","--release","--offline","--locked","-p","mpcs","--lib","roundtrip_all_sizes","--","--nocapture"],1),
    ("pcs-wrong-point-value",["test","--release","--offline","--locked","-p","mpcs","--lib","wrong_v_and_wrong_r_rejected","--","--nocapture"],1),
    ("pcs-cross-statement",["test","--release","--offline","--locked","-p","mpcs","--lib","verify_rejects_cross_statement_proof","--","--nocapture"],1),
    ("pcs-every-byte-multilevel",["test","--release","--offline","--locked","-p","mpcs","--lib","flip_any_byte_rejected_multilevel","--","--nocapture"],1),
    ("source-vs-pcs-binding",["test","--release","--offline","--locked","-p","mprove","--lib","prepared_pcs_early_vs_roundtrip_and_rejections","--","--nocapture"],1),
]
for name,args,count in jobs:
    argv=[cargo]+args;start=time.monotonic()
    run=subprocess.run(argv,cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    path=OUT/("native-"+name+".log");path.write_bytes(run.stdout)
    if run.returncode:raise SystemExit(f"NATIVE_B_REJECT: {name} exit{run.returncode}")
    if count is not None:
        matched=re.findall(rb"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored",run.stdout)
        if len(matched)!=1 or tuple(int(x) for x in matched[0])!=(count,0,0):
            raise SystemExit(f"NATIVE_B_REJECT: {name} missing/changed native controls")
    rows.append({"label":name,"argv":argv,"exit":run.returncode,"passed":count,
                 "seconds":time.monotonic()-start,"log":str(path.relative_to(ROOT)),
                 "log_sha256":hashlib.sha256(run.stdout).hexdigest()})
    print(f"NATIVE_B_STEP_PASS {name}",flush=True)
binding=json.loads((OUT/"source-bindings.json").read_text())
for name,h in binding["files"].items():
    if hashlib.sha256((ROOT/name).read_bytes()).hexdigest()!=h:
        raise SystemExit("NATIVE_B_REJECT: source drift "+name)
receipt={"schema":"magnetar.native-b.v1","source_bindings_sha256":hashlib.sha256((OUT/"source-bindings.json").read_bytes()).hexdigest(),
         "cargo":subprocess.check_output([cargo,"--version"],env=env,text=True).strip(),
         "rustc":subprocess.check_output(["rustc","--version"],env=env,text=True).strip(),
         "environment":"user-local toolchain; inherited missing RUSTC_WRAPPER removed",
         "checks":rows,"passed_tests":sum(x["passed"] or 0 for x in rows),
         "protocol_source_changed":False,"whole_system_bound":"UNKNOWN"}
(OUT/"native-receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
print(f"NATIVE_B_PASS; genuine_controls={receipt['passed_tests']}; complete bound=UNKNOWN")
