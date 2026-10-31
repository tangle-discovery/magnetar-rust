#!/usr/bin/env python3
"""Public verifier entry point, tiny invalid proofs; isolate panic in a child."""
from pathlib import Path
import resource, subprocess
root=Path(__file__).resolve().parents[3]
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
for n in [34,35,36]:
    cmd=["artifacts/prover-rate/pcs/audit-bin","--query-envelope",str(n)]
    r=subprocess.run(cmd,cwd=root,text=True,capture_output=True)
    print("ARGV",cmd,"EXIT",r.returncode,flush=True)
    print(r.stdout+r.stderr,flush=True)
    if n == 34: assert r.returncode == 0 and "accepted=false" in r.stdout
    else: assert r.returncode == -6 and "n >= 1" in r.stderr
print("ENVELOPE_REPRODUCED n34_returns_false n35_n36_abort_u32_domain")
