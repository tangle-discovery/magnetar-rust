#!/usr/bin/env python3
"""Receipt-ruler calibration; modified counter fixtures are not prover evidence."""
import copy
import json
from pathlib import Path
import re
import assess as m

here = Path(__file__).resolve().parent
packet = m.load(here / "compact-native-receipts.json")
work = m.load(here / "work-units.json")
elf = m.digest(Path("guests/scale/bin/fibonacci-scale.e20.elf"))
seed = m.digest(Path("/home/agent/workspace/independent-profile-j/seed.bin"))
assert m.assess(packet, work, elf, seed)["status"] == "RECEIPT_RECONCILIATION_COMPLETE"
rows = [{"case": "actual_native_packet", "outcome": "reconciled"}]


def reject(label, change):
    p = copy.deepcopy(packet)
    change(p)
    try:
        m.assess(p, work, elf, seed)
    except (ValueError, KeyError):
        rows.append({"case": label, "outcome": "rejected"})
        return
    raise AssertionError(label + " accepted")


reject("NaN_cpu", lambda p: p["baseline"]["final"].update(cpu_s=float("nan")))
reject("missing_stage", lambda p: p["baseline"]["boundaries"].pop())
reject("stale_source", lambda p: p["baseline"]["meta"].update(source="0" * 40))
reject("false_exit_code", lambda p: p["baseline"]["final"].update(exit_code=False))
reject("different_proof", lambda p: p["instrumented"]["raw_files"]["proof.bin"].update(sha256="0" * 64))

# A valid counter chronology favoring the rival must remain admissible.
# This fixture changes observations, never production proving code or proofs.
p = copy.deepcopy(packet)
for name in ("baseline", "instrumented"):
    run = p[name]
    last = run["boundaries"][-1]
    total_wall = last["event"]["wall_s"]
    total_cpu = last["event"]["snapshot"]["cpu_s"]
    if name == "instrumented":
        total_cpu = float(m.RESOURCE.search(last["resource_event"]["line"])[2])
    weights = [20 if b["stage"] == "pcs" else 1 for b in run["boundaries"]]
    cumulative = 0
    for b, weight in zip(run["boundaries"], weights):
        cumulative += weight
        wall, cpu = total_wall * cumulative / sum(weights), total_cpu * cumulative / sum(weights)
        b["event"]["wall_s"] = wall
        b["event"]["snapshot"]["cpu_s"] = cpu
        if name == "instrumented":
            line = b["resource_event"]["line"]
            line = re.sub(r"wall_total_s=\S+", "wall_total_s=" + repr(wall), line)
            b["resource_event"]["line"] = re.sub(r"cpu_total_s=\S+", "cpu_total_s=" + repr(cpu), line)
r = m.assess(p, work, elf, seed)
for run in r["runs"].values():
    assert run["groups"]["early_plus_final_PCS"]["cpu_s"] > run["groups"]["VS_plus_tape"]["cpu_s"]
rows.append({"case": "rival_dominates_synthetic_counters", "outcome": "admissible; no favored-hypothesis gate"})
print(json.dumps({"scope": "measurement-ruler calibration only", "rows": rows, "pass": len(rows), "fail": 0}, indent=2))
