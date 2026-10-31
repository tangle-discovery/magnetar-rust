#!/usr/bin/env python3
"""Extract our two checked Knowledge code pages and rerun their arithmetic.

Usage from Knowledge store root:
python3 -c 'import pathlib; exec(pathlib.Path("pages/magnetar-rust-sandbox/work/noninteractive/artifacts/run-j/replay-code-pages.py.md").read_text().split("```python\n",1)[1].rsplit("\n```",1)[0])'
"""
from pathlib import Path
import subprocess
import sys
import tempfile

prefix = Path("pages/magnetar-rust-sandbox/work/noninteractive/artifacts/run-j")
with tempfile.TemporaryDirectory(prefix="magnetar-theorem-j-") as temp:
    for name, language in [("certificate.py", "python"), ("inputs.json", "json")]:
        s = (prefix / (name + ".md")).read_text()
        start = "```" + language + "\n"
        if not s.startswith(start) or not s.endswith("\n```\n"):
            raise ValueError("malformed code page: " + name)
        (Path(temp) / name).write_text(s[len(start):-len("\n```\n")])
    subprocess.run([sys.executable, str(Path(temp) / "certificate.py"), "--self-test",
                    str(Path(temp) / "inputs.json")], check=True)
