#!/usr/bin/env python3
"""Calibrate the count validator against complete and degraded component receipts."""
import pathlib
import re
import subprocess
import tempfile

root=pathlib.Path(__file__).resolve().parents[1]
geometry=root/"benches/pcs-encode-open/geometry-e20.log"
original=(root/"benches/pcs-encode-open/component-n27.log").read_text()
variants={"complete":original,
    "missing-completion":original.replace("PCS_PROBE_OK honest=true wrong_value=false changed_row=false", ""),
    "nonfinite-wall":re.sub(r"phase=commit wall_s=[\d.]+", "phase=commit wall_s=NaN",original),
    "missing-opened-row":original.replace("opened level=0 rows=149", "opened level=0 rows="),
    "wrong-shape":original.replace("params n=27", "params n=26")}
with tempfile.TemporaryDirectory(dir=root/"target") as td:
    for name,content in variants.items():
        f=pathlib.Path(td)/"receipt.log"; f.write_text(content)
        p=subprocess.run(["python3",str(root/"scripts/pcs-work-count.py"),str(geometry),str(f)],cwd=root,capture_output=True)
        assert (p.returncode==0)==(name=="complete"),name
        print(f"{name}: {'accepted' if p.returncode==0 else 'rejected'}")
print("PCS_COUNT_CANARIES_OK")
