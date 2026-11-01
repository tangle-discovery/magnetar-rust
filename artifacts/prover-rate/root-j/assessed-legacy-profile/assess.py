#!/usr/bin/env python3
"""Reconcile supplied native receipts; this does not rerun proving or certify soundness."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import re

SOURCE = "9d14b0f33acc65b8ab4d87ec9168eb95f94e58ed"
TOP = "guest_exec build_vs prepare_pcs prove_vs twist_regs twist_ram tape scan state shift store shout assemble pcs rom_open ram0_open serialize".split()
RESOURCE = re.compile(r"wall_total_s=(\S+) cpu_total_s=(\S+) lifetime_peak_rss_kib=(\S+)")


def number(x):
    if isinstance(x, bool) or not isinstance(x, (int, float)) or not math.isfinite(x) or x < 0:
        raise ValueError("nonfinite, negative, or nonnumeric counter")
    return x


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path):
    text = path.read_text()
    if text.startswith("```"):
        text = text.split("\n", 1)[1].rsplit("\n```", 1)[0]
    return json.loads(text)


def assess(packet, work, elf_hash, seed_hash):
    trace = packet["trace"]
    if trace["records"] != 1 << 20 or trace["log_t"] != 20:
        raise ValueError("wrong trace bucket")
    if trace["active_micro_rows"] <= 1 << 19 or trace["active_micro_rows"] + trace["halted_rows"] != trace["records"]:
        raise ValueError("tiny or inconsistent active trace")
    if packet["baseline"]["meta"]["source"] != SOURCE:
        raise ValueError("wrong baseline source")
    if (work["q"], work["log_m"], work["witness_columns"], work["components"], work["mosaic_log_bits"]) != (1 << 20, 13, 4096, 59, 33):
        raise ValueError("source geometry does not match receipt workload")
    result = {"scope": "unsafe-baseline native receipt reconciliation, not independent timing remeasurement",
              "full_system_security": "UNESTABLISHED", "trace": trace, "work_units": work,
              "work_unit_caveat": "dimensions and stored sparse entries, not executed multiplication/instruction counts",
              "binary_identity_caveat": "worker binary hashes are bound in native metadata; root has not rehashed remote binary bytes",
              "runs": {}}
    for name in ("baseline", "instrumented"):
        run, final = packet[name], packet[name]["final"]
        if final.get("complete") is not True or isinstance(final["exit_code"], bool) or final["exit_code"] != 0:
            raise ValueError("native run did not complete")
        wall, cpu, peak = [number(final[k]) for k in ("elapsed_s", "cpu_s", "rss_kib_lifetime_peak")]
        if not min(wall, cpu, peak) > 0:
            raise ValueError("empty native receipt")
        meta = run["meta"]
        identities = {x["sha256"] for x in meta["inputs"]}
        if not {elf_hash, seed_hash} <= identities:
            raise ValueError("ELF/input identity mismatch")
        argv = meta["argv"]
        if argv[argv.index("--cycles") + 1] != "1048576":
            raise ValueError("wrong requested cycles")
        if meta["env"]["RAYON_NUM_THREADS"] != "8":
            raise ValueError("wrong requested Rayon pool")
        if [x["stage"] for x in run["boundaries"]] != TOP:
            raise ValueError("incomplete, repeated, or reordered stages")
        rows, previous_wall, previous_cpu, previous_internal = [], 0, 0, None
        high_water = 0
        for boundary in run["boundaries"]:
            event, label = boundary["event"], boundary["stage"]
            arrival = number(event["wall_s"])
            if arrival < previous_wall or arrival > wall:
                raise ValueError("event outside ordered native lifetime")
            current_cpu = number(event["snapshot"]["cpu_s"])
            internal = None
            kernel_peak = number(event["snapshot"]["hwm_kib"])
            if name == "instrumented":
                match = RESOURCE.search(boundary["resource_event"]["line"])
                if not match:
                    raise ValueError("missing native process counters")
                internal, current_cpu, kernel_peak = map(float, match.groups())
                for x in (internal, current_cpu, kernel_peak):
                    number(x)
            if current_cpu < previous_cpu or current_cpu > cpu:
                raise ValueError("process CPU outside ordered lifetime")
            native_wall = arrival - previous_wall if previous_internal is None else internal - previous_internal
            number(native_wall)
            rows.append({"stage": label, "wall_s": native_wall, "arrival_wall_s": arrival - previous_wall,
                         "cpu_s": current_cpu - previous_cpu,
                         "observed_cpu_parallelism": (current_cpu - previous_cpu) / native_wall if native_wall else None,
                         "cpu_method": "getrusage" if name == "instrumented" else "proc ticks at arrival",
                         "kernel_stage_peak_kib_if_new_high": kernel_peak if kernel_peak > high_water else None,
                         "kernel_cumulative_peak_kib": kernel_peak,
                         "sampled_stage_RSS_peak": "see worker full report; compact packet contains boundary snapshots only"})
            high_water = max(high_water, kernel_peak)
            previous_wall, previous_cpu, previous_internal = arrival, current_cpu, internal
        tail_cpu, tail_wall = cpu - previous_cpu, wall - previous_wall
        cpu_residual = sum(x["cpu_s"] for x in rows) + tail_cpu - cpu
        if abs(cpu_residual) > 1e-8 or abs(cpu - number(final["last_proc"]["cpu_s"])) > 0.1:
            raise ValueError("CPU reconciliation failed")
        by_name = {x["stage"]: x for x in rows}
        groups = {}
        for group, labels in {"VS_plus_tape": ["prove_vs", "tape"], "early_plus_final_PCS": ["prepare_pcs", "pcs"]}.items():
            groups[group] = {"wall_s": sum(by_name[s]["wall_s"] for s in labels),
                             "cpu_s": sum(by_name[s]["cpu_s"] for s in labels)}
            groups[group]["wall_share_of_proving"] = groups[group]["wall_s"] / sum(x["wall_s"] for x in rows)
            groups[group]["cpu_share_of_proving"] = groups[group]["cpu_s"] / sum(x["cpu_s"] for x in rows)
        result["runs"][name] = {"source": meta["source"], "binary_sha256": meta["binary"]["sha256"],
            "wall_s": wall, "cpu_s": cpu, "kernel_lifetime_peak_kib": peak,
            "observed_average_cpu_parallelism": cpu / wall, "max_threads_observed": final["max_threads"],
            "padded_cycles_per_s": trace["records"] / wall, "retired_instructions_per_s": trace["retired_rv64i"] / wall,
            "nominal_7_2M_target_ratio_no_hardware_normalization": 7200000 * wall / trace["records"],
            "cpu_closure_residual_s": cpu_residual, "post_prover_cli_cpu_s": tail_cpu,
            "post_prover_cli_wall_s": tail_wall, "groups": groups, "stages": rows}
    a, b = packet["baseline"]["raw_files"], packet["instrumented"]["raw_files"]
    if a["proof.bin"] != b["proof.bin"] or a["public.json"] != b["public.json"]:
        raise ValueError("instrumentation did not preserve output identities")
    result["output_identities"] = {"proof": a["proof.bin"], "public": a["public.json"]}
    result["first_instrumented_failure"] = packet["first_instrumented_failure"]
    result["status"] = "RECEIPT_RECONCILIATION_COMPLETE"
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("packet", type=Path)
    p.add_argument("work", type=Path)
    p.add_argument("elf", type=Path)
    p.add_argument("seed", type=Path)
    a = p.parse_args()
    print(json.dumps(assess(load(a.packet), load(a.work), digest(a.elf), digest(a.seed)), indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
