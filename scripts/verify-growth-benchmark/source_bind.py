#!/usr/bin/env python3
"""Emit immutable source/ancestry/basis hashes for the three registered arms."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

repo = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
refs = ["112c26573e242ca91f60ab1f885e1ca956c6faac",
        "2adaf6dbf3970e26cab0708dea9020fa56364544",
        "9a945f651e3b2f2e1b1e78901c497ea10b9872e5"]


def git(*args):
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


data = {"versions": {}, "ancestry": {}}
for ref in refs:
    version = {"commit": git("show", "-s", "--format=%H %T %P", ref),
               "crates_tree": git("rev-parse", ref + ":crates"), "files": {}}
    for name in ["Cargo.toml", "Cargo.lock", "crates/mpcs/src/params.rs", "crates/mpcs/src/rs.rs",
                 "crates/mpcs/src/commit.rs", "crates/mpcs/src/evalarg.rs", "crates/mfield/src/lib.rs",
                 "crates/mfield/src/intrinsics.rs", "crates/mhash/src/transcript.rs", "crates/mprove/src/c3.rs"]:
        b = subprocess.check_output(["git", "-C", str(repo), "show", ref + ":" + name])
        version["files"][name] = {"blob": git("rev-parse", ref + ":" + name), "sha256": hashlib.sha256(b).hexdigest()}
    data["versions"][ref] = version
for lo, hi in [(refs[0], refs[1]), (refs[1], refs[2])]:
    data["ancestry"][lo + ".." + hi] = {"merge_base": git("merge-base", lo, hi),
                                            "commit_count": git("rev-list", "--count", lo + ".." + hi)}
print(json.dumps(data, indent=2))
