#!/usr/bin/env python3
"""Native process receipt; does not infer per-stage CPU from wall marks."""
import hashlib, json, os, pathlib, resource, subprocess, sys, time
p=pathlib.Path(__file__).resolve().parent
root=p.parents[2]
argv=sys.argv[1:]
if not argv: raise SystemExit("usage: measure.py EXECUTABLE ARG...")
binary=root/argv[0]
env=dict(os.environ, MAGNETAR_THREADS="8",RAYON_NUM_THREADS="8",MAGNETAR_TIMING="1",MAGNETAR_RSS="1")
env.pop("RUSTC_WRAPPER",None)
before=resource.getrusage(resource.RUSAGE_CHILDREN)
t=time.monotonic()
r=subprocess.run(argv,cwd=root,env=env)
elapsed=time.monotonic()-t
after=resource.getrusage(resource.RUSAGE_CHILDREN)
receipt={"argv":argv,"exit_code":r.returncode,"elapsed_s":elapsed,
 "cpu_s":(after.ru_utime+after.ru_stime)-(before.ru_utime+before.ru_stime),
 "max_rss_kib":after.ru_maxrss,"MAGNETAR_THREADS":8,"RAYON_NUM_THREADS":8,
 "binary_sha256":hashlib.sha256(binary.read_bytes()).hexdigest(),
 "source_head":subprocess.check_output(["git","rev-parse","HEAD"],cwd=root,text=True).strip(),
 "scope":"whole native process; stage wall/CPU marks and process HWM are reported by incumbent commit-bench"}
print("NATIVE_RECEIPT "+json.dumps(receipt),flush=True)
raise SystemExit(r.returncode)
