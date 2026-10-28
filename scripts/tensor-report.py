#!/usr/bin/env python3
"""Read native receipts as data; fail closed on absent rungs or bad bindings."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import statistics


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def records(path):
    rows = []
    for line in path.read_text().splitlines():
        if line.startswith("[tensor-profile] "):
            row = json.loads(line[len("[tensor-profile] "):])
            for key in ["wall_ns", "process_cpu_ns", "alloc_calls", "alloc_bytes", "work_units"]:
                value = row[key]
                if not isinstance(value, int) or isinstance(value,bool) or value < 0:
                    raise ValueError("incomplete profile "+key)
            rows.append(row)
    return rows


def coarse_prove(path):
    # Existing tmark substeps share one clock. Sum ALL boundary deltas
    # since the previous coarse marker, rather than losing nested work.
    coarse = set("guest_exec build_vs prove_vs twist_regs twist_ram tape scan state shift store shout assemble pcs rom_open ram0_open serialize".split())
    result = []
    acc = dict(wall_ns=0,process_cpu_ns=0,alloc_calls=0,alloc_bytes=0)
    for r in records(path):
        if r["stage"] == "prove_c3":
            break
        if r["work_kind"] != "stage_boundary":
            continue
        for key in acc:
            acc[key] += r[key]
        if r["stage"] in coarse:
            result.append({"stage":r["stage"],**acc,"rss_end_B":r["rss_end_B"],
                           "process_hwm_B":r["process_hwm_B"],"threads_at_end":r["threads_at_end"]})
            acc = dict.fromkeys(acc,0)
    return result


def inspect(directory, strict):
    data = json.loads((directory/"receipt.json").read_text())
    by_k = {r["k"]:r for r in data["rungs"]}
    if strict and set(by_k) != set(range(12,21)):
        raise ValueError("e12..e20 rung set incomplete")
    for k,r in sorted(by_k.items()):
        if r["status"] != "MEASURED":
            if strict:
                raise ValueError(f"e{k} incomplete: {r.get('blocker','running')}")
            continue
        if r["actual_log2T"] != k or not (2**(k-1) < r["retired"] <= 2**k):
            raise ValueError(f"e{k} is not a true-trace rung")
        for name,item in r["artifacts"].items():
            if digest(directory/f"e{k}"/name) != item["sha256"]:
                raise ValueError("artifact hash mismatch")
        samples = r["verify_samples"]
        if len(samples) != 4:
            raise ValueError("warmup+3 sample set incomplete")
        for sample in samples:
            for key in ["wall_ms","cpu_ms"]:
                v = sample[key]
                if isinstance(v,bool) or not isinstance(v,(int,float)) or not math.isfinite(v) or v <= 0:
                    raise ValueError("invalid measurement")
            if sample["exit"] or "ACCEPT" not in Path(sample["log"]).read_text():
                raise ValueError("honest proof did not accept")
        for key,source in [("median_verify_ms","wall_ms"),("cpu_ms","cpu_ms")]:
            value = statistics.median(s[source] for s in samples[1:])
            if value != r[key]:
                raise ValueError("reported median differs from raw samples")
        probes = r["rejection_probes"]
        labels = [Path(p["log"]).stem for p in probes]
        if len([s for s in labels if s.startswith("flip-")]) < 16 or not all(x in labels for x in ["truncate","wrong-output","cross-key"]):
            raise ValueError("rejection coverage incomplete")
        for p in probes:
            if p["exit"] != 1 or "REJECT" not in Path(p["log"]).read_text():
                raise ValueError("probe did not reject")
        profile = directory/f"e{k}"/"profile.log"
        if profile.exists():
            profile_rows = records(profile)
            if not profile_rows or "run 4/4" not in profile.read_text():
                raise ValueError("profile repetition set incomplete")
            r["profile_terminal"] = [p for p in profile_rows if p["stage"] == "verify_lag"]
        elif strict:
            raise ValueError("missing per-level profile")
        print(f"| {data['source']} {data['commit']} | 2^{k} | {r['median_verify_ms']:.6f} | {r['cpu_ms']:.6f} | {r['proof_B']} | ACCEPT | {r['rejection']} | sandbox-aba130491026; CPU0-3; threads4 |")
    if strict:
        ratio = by_k[20]["median_verify_ms"]/by_k[12]["median_verify_ms"]
        print(f"TENSOR_GROWTH {data['source']} e12->e20 {ratio:.9f} {'PASS' if ratio<=8 else 'FAIL'} <=8 (scope: this host/input/ELF ladder)")
    return data


def main():
    p = argparse.ArgumentParser()
    p.add_argument("directories", nargs="+", type=Path)
    p.add_argument("--strict", action="store_true")
    args = p.parse_args()
    print("| source | cycles | median_verify_ms | cpu_ms | proof_B | honest | rejection | host |")
    print("|---|---|---|---|---|---|---|---|")
    data = [inspect(d,args.strict) for d in args.directories]
    for directory in args.directories:
        profile = directory/"e20"/"prove.log"
        if profile.exists():
            (directory/"e20-profile-stages.json").write_text(json.dumps(coarse_prove(profile),indent=2)+"\n")
    print("TENSOR_RECEIPTS_CHECKED" if args.strict else "TENSOR_PARTIAL_EVIDENCE_ONLY")


if __name__ == "__main__":
    main()
