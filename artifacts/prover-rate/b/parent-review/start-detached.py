#!/usr/bin/env python3
"""Detach one validation controller from the interactive exec process group."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import time

ap = argparse.ArgumentParser()
ap.add_argument("--marker", required=True)
ap.add_argument("--cwd", required=True)
ap.add_argument("argv", nargs=argparse.REMAINDER)
a = ap.parse_args()
cmd = a.argv[1:] if a.argv[:1] == ["--"] else a.argv
marker = Path(a.marker).resolve()
intent = {"utc": time.strftime("%FT%TZ", time.gmtime()), "argv": cmd,
          "cwd": str(Path(a.cwd).resolve()), "start_new_session": True,
          "status": "launch intent, completion requires guard final.json"}
fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(intent, f, indent=2)
    f.flush()
    os.fsync(f.fileno())
with Path(str(marker) + ".stdout.log").open("wb") as out, \
        Path(str(marker) + ".stderr.log").open("wb") as err:
    p = subprocess.Popen(cmd, cwd=a.cwd, stdin=subprocess.DEVNULL,
                         stdout=out, stderr=err, start_new_session=True)
intent.update({"controller_pid": p.pid, "session_id": os.getsid(p.pid)})
marker.write_text(json.dumps(intent, indent=2) + "\n")
print(json.dumps(intent), flush=True)
