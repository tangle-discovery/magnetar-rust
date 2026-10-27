#!/usr/bin/env python3
"""Calibrate FS regressions against omitted binding; restore sources always."""
import hashlib
import json
from pathlib import Path
import subprocess


def main():
    root = Path.cwd()
    out = root / "work/prover-rate/sumcheck-materialization/artifacts"
    arms = [
        ("omit-sumcheck-round-message", "crates/msumcheck/src/lib.rs",
         ["        ts.absorb_fields256(dom, round_poly);\n"],
         ["cargo", "test", "--release", "--offline", "--locked", "-p", "msumcheck", "--test", "fs_binding"]),
        ("omit-vs-terminal-tuple", "crates/mspartan/src/virtual.rs",
         ["    ts.absorb_fields256(dom::VS_ALPHA, &terminals);\n"],
         ["cargo", "test", "--release", "--offline", "--locked", "-p", "mspartan", "--test", "fs_binding",
          "every_vs_message_precedes_its_coin_and_full_terminal_tuple_precedes_alpha"]),
        ("omit-vs-outer-messages", "crates/mspartan/src/virtual.rs",
         ["        ts.absorb_fields256(dom::VS_RROW_BIN, &p0);\n",
          "        ts.absorb_fields256(dom::VS_RROW_FLD, &p1);\n",
          "        ts.absorb_fields256(dom::VS_RROW_BIN, &proof.outer[0][i]);\n",
          "        ts.absorb_fields256(dom::VS_RROW_FLD, &proof.outer[1][i]);\n"],
         ["cargo", "test", "--release", "--offline", "--locked", "-p", "mspartan", "--test", "fs_binding",
          "every_vs_message_precedes_its_coin_and_full_terminal_tuple_precedes_alpha"]),
    ]
    rows = []
    for name, source, removals, argv in arms:
        path = root / source
        original = path.read_bytes()
        changed = original.decode()
        for removal in removals:
            assert removal in changed, (name, removal)
            changed = changed.replace(removal, "")
        before = hashlib.sha256(original).hexdigest()
        try:
            path.write_text(changed)
            result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            (out / (name + ".log")).write_bytes(result.stdout)
        finally:
            path.write_bytes(original)
        assert path.read_bytes() == original
        # Compilation errors do not count as a detected security mutation.
        assert result.returncode != 0 and b"test result: FAILED" in result.stdout, name
        rows.append(dict(name=name, source=source, argv=argv, exit=result.returncode,
                         restored_sha256=before, outcome="REGRESSION_DETECTED"))
    (out / "mutation-results.json").write_text(json.dumps(rows, indent=2) + "\n")
    print("MUTATIONS_REJECTED", len(rows))


if __name__ == "__main__":
    main()
