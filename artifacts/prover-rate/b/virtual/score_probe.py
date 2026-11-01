#!/usr/bin/env python3
"""Score frozen native data independently; incomplete/degraded output fails."""
import argparse
import csv
import io
import json
from pathlib import Path

NAMES = {f"{p}_{c}" for p in ("regs", "ram") for c in
         ("honest", "value", "cycle", "column", "consumer", "duplicate", "missing", "round", "prior", "point_echo", "auxiliary")}
NAMES |= {"ram_initial_memory"}
NAMES |= {f"shift_{c}" for c in ("honest", "value", "cycle", "column", "consumer", "round")}
NAMES |= {f"{p}_{c}" for p in ("pc","fetch","state_in","state_out") for c in
          ("honest","value","cycle","column","consumer","round","committed_source")}
NAMES |= {"fetch_rom","state_in_entry","state_out_entry"}
NAMES |= {f"ram_address_{c}" for c in ("honest","value","cycle","column","consumer","round","committed_source")}
NAMES |= {f"shout_address_{c}" for c in ("honest","committed_source","geometry","round")}
NAMES |= {f"shout_address_{c}" for c in ("truncated","trailing","version")}
NAMES |= {"terminal_direct_honest","terminal_virtual","terminal_unknown_geometry"}
NAMES |= {"terminal_located_honest","terminal_missing_location","terminal_wrong_location"}
NAMES |= {"terminal_hidden_virtual","terminal_empty_hidden_virtual","direct_geometry_honest",
          "partition_shape_honest","partition_missing","resolve_direct_honest","resolve_duplicate_geometry"}
HONEST = {"regs_honest", "ram_honest", "shift_honest", "pc_honest", "fetch_honest", "state_in_honest", "state_out_honest"}
HONEST |= {"ram_address_honest","shout_address_honest","terminal_direct_honest"}
HONEST |= {"terminal_located_honest"}
HONEST |= {"direct_geometry_honest","partition_shape_honest","resolve_direct_honest"}
FIELDS = ["case", "consumer_accept", "residual_mismatches", "address_mismatches", "initial_mismatches"]

def assess(raw):
    reader = csv.DictReader(io.StringIO(raw), delimiter="\t")
    if reader.fieldnames != FIELDS:
        raise ValueError("noncanonical header")
    rows = list(reader)
    if len(rows) != len(NAMES) or {r["case"] for r in rows} != NAMES:
        raise ValueError("incomplete, duplicate or unexpected cases")
    for row in rows:
        if set(row) != set(FIELDS) or row["consumer_accept"] not in ("true", "false"):
            raise ValueError("malformed row")
        for key in FIELDS[2:]:
            if not row[key].isdigit():
                raise ValueError("missing/noninteger count")
        accepted = row["consumer_accept"] == "true" and all(int(row[k]) == 0 for k in FIELDS[2:])
        if accepted != (row["case"] in HONEST):
            raise ValueError("wrong acceptance: " + row["case"])
    return {"cases": len(rows), "honest": len(HONEST), "rejected": len(rows) - len(HONEST),
            "scope": "unintegrated native consumer APIs, exact residual checks; no C3/security closure"}

def calibrate():
    lines = ["\t".join(FIELDS)]
    for name in sorted(NAMES):
        lines.append("\t".join([name, "true" if name in HONEST else "false", "0", "0", "0"]))
    good = "\n".join(lines) + "\n"
    assess(good)
    bads = [good.replace("regs_value\tfalse", "regs_value\ttrue"),
            "\n".join(lines[:-1]), good.replace("regs_honest\ttrue", "regs_honest\tfalse"),
            good.replace("\t0\t0\t0", "\tNaN\t0\t0", 1), good.replace("\t0\t0\t0", "\t\t0\t0", 1),
            good + lines[-1] + "\n", "PASS\n"]
    for raw in bads:
        try:
            assess(raw)
        except (ValueError, TypeError):
            continue
        raise AssertionError("degraded scorer canary accepted")
    return len(bads)

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("raw", type=Path)
    args = ap.parse_args()
    result = assess(args.raw.read_text())
    result["scorer_canaries_rejected"] = calibrate()
    print(json.dumps(result, sort_keys=True))
