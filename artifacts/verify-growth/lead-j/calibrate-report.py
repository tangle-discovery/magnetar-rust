#!/usr/bin/env python3
"""Synthetic calibration of receipt arithmetic. This is no zkVM measurement."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    root = Path(__file__).resolve().parents[3]
    scorer = root / "scripts/verify-growth-report.py"
    small = {"source_commit": "1" * 40, "binary_sha256": "2" * 64,
             "proof_sha256": "3" * 64, "vk_sha256": "4" * 64,
             "input_hex": "00" * 32, "hardware": {"cpu": "SYNTHETIC"},
             "host_configuration": "SYNTHETIC", "workload": "calibration-only",
             "argv": ["synthetic-verifier", "--cycles", "4096"],
             "environment": {"scope": "synthetic"}, "raw_receipt": "synthetic-only",
             "requested_cycles": 4096, "retired_instructions": 4096,
             "virtual_rows": 8192, "padded_rows": 8192,
             "samples": [{"exit": 0, "wall_ms": x, "cpu_ms": x, "maxrss_kib": 100,
                          "raw_output": "synthetic"} for x in (9, 10, 11)],
             "controls": {name: {"exit": 1, "argv": ["synthetic"], "raw_output": "synthetic"}
                          for name in ("modified_proof", "wrong_output", "cross_program")}}
    large = copy.deepcopy(small)
    for key in ("requested_cycles", "retired_instructions", "virtual_rows", "padded_rows"):
        large[key] *= 256
    large["argv"] = ["synthetic-verifier", "--cycles", "1048576"]
    large["proof_sha256"] = "5" * 64
    large["samples"] = [{"exit": 0, "wall_ms": x, "cpu_ms": x, "maxrss_kib": 200,
                         "raw_output": "synthetic"} for x in (79, 80, 81)]
    cases = [("known-good-exact-eight", small, large, 0)]
    for name, mutate in (
        ("missing-samples", lambda d: d.pop("samples")),
        ("nan-timing", lambda d: d["samples"][0].update(wall_ms=float("nan"))),
        ("blank-timing", lambda d: d["samples"][0].update(wall_ms="")),
        ("zero-timing", lambda d: d["samples"][0].update(wall_ms=0)),
        ("null-sample", lambda d: d["samples"].__setitem__(0, None)),
        ("nonobject-controls", lambda d: d.update(controls=["not a native control"])),
        ("honest-rejects", lambda d: d["samples"][0].update(exit=1)),
        ("modified-accepts", lambda d: d["controls"]["modified_proof"].update(exit=0)),
        ("changed-binary", lambda d: d.update(binary_sha256="f" * 64)),
        ("changed-host", lambda d: d.update(host_configuration="another")),
        ("overrun", lambda d: d.update(retired_instructions=d["requested_cycles"] + 1)),
    ):
        degraded = copy.deepcopy(large)
        mutate(degraded)
        cases.append((name, small, degraded, 2))
    padded = copy.deepcopy(large)
    padded["retired_instructions"] = small["retired_instructions"]
    padded["virtual_rows"] = small["virtual_rows"]
    cases.append(("padding-is-separate", small, padded, 0))
    excessive = copy.deepcopy(large)
    for sample in excessive["samples"]:
        sample["wall_ms"] *= 2
    cases.append(("sixteenfold-exceeds-bar", small, excessive, 0))
    rows = []
    with tempfile.TemporaryDirectory() as directory:
        for name, a, b, expected in cases:
            paths = [Path(directory) / "small.json", Path(directory) / "large.json"]
            for path, data in zip(paths, (a, b)):
                path.write_text(json.dumps(data))
            result = subprocess.run([sys.executable, str(scorer), *map(str, paths)],
                                    capture_output=True, text=True)
            assert result.returncode == expected, (name, result.stdout, result.stderr)
            output = json.loads(result.stdout)
            if name == "known-good-exact-eight":
                assert output["verifier_growth"] == 8 and output["growth_at_most_8"]
            if name == "padding-is-separate":
                assert not output["exact_retired_256x"]
                assert output["dimension_ratios"]["retired_instructions"] == 1
            if name == "sixteenfold-exceeds-bar":
                assert output["verifier_growth"] == 16 and not output["growth_at_most_8"]
            rows.append({"case": name, "exit": result.returncode, "output": output})
    print(json.dumps({"scope": "synthetic assessor calibration only", "cases": rows}, indent=2))
    print(f"VERIFIER_RECEIPT_CALIBRATION_PASS {len(cases)}/{len(cases)}")


if __name__ == "__main__":
    main()
