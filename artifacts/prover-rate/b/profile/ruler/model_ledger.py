#!/usr/bin/env python3
"""Source geometry and historical-diagnosis ledger; no timing extrapolation."""
import csv
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "Cargo.toml").is_file())
OUT = Path(__file__).resolve().parent.parent


def identity(path):
    p = Path(path)
    return {"path": str(p), "bytes": p.stat().st_size,
            "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}


def main():
    trace_lines = (OUT / "e20/trace.stdout.log").read_text().splitlines()
    trace = json.loads(trace_lines[0])
    if trace["log_t"] != 20 or trace["records"] != 1 << 20 or trace["retired_rv64i"] <= 1 << 19:
        raise ValueError("not true e20 source work")
    rel = {}
    for line in trace_lines:
        if line.startswith("REL "):
            name = line.split()[1]
            rel[name] = {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", line)}
    witness_line = next(line for line in trace_lines if line.startswith("WITNESS "))
    witness = {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", witness_line)}
    mosaic_line = next(line for line in trace_lines if line.startswith("MOSAIC "))
    mosaic = {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", mosaic_line)}
    components = [{k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", line)}
                  for line in trace_lines if line.startswith("COMPONENT ")]
    if len(components) != mosaic["components"] or sum(1 << c["log_bits"] for c in components) != mosaic["component_bits"]:
        raise ValueError("source component counts do not reconcile")
    stages = [
        ("guest_exec", "retired RV64I instructions and padded micro rows", "guest execution/trace construction outside proof-only stopwatch", "mprove/src/protocol3.rs"),
        ("build_vs", "rows * witness columns; sparse binary/field relation nonzeros", "dual SIMD R1CS shares one witness; paper5.1", "mprove/src/protocol3.rs"),
        ("prepare_pcs", "components; logical/packed bits; packed F128 slots", "Mosaic packs direct+auxiliary segments before first challenge; virtual segments uncommitted; paper5.2,5.5step1", "mprove/src/pcs.rs"),
        ("prove_vs", "T; two relation nonzero counts; logT instance rounds + row rounds", "two lockstep outer reductions, six terminal batch, shared inner, per-segment consistency; paper4.3,5.3", "mspartan/src/sparse_outer.rs"),
        ("twist_regs", "T; address-bit domain6, split2, two reads/one write", "BinaryTwist one-hot register addresses and increments consume virtual values; paper4.4,5.5step3", "mprove/src/memwire.rs"),
        ("twist_ram", "T; address-bit domain27, split3, one read/one write", "BinaryTwist mutable RAM and increments; paper4.4,5.5step4", "mprove/src/memwire.rs"),
        ("tape", "T; input32bytes/output8bytes; tape components source geometry", "public-input/output consistency; no separate paper tape timing row", "mprove/src/memstages.rs"),
        ("scan", "T; synthetic2-cell link", "I/O consistency implementation step; no separate paper stopwatch", "mprove/src/c3.rs"),
        ("state", "T; state width a_rom+33; adjacency and boundary binding", "fetch/decode/execute adjacency and public boundaries; paper5.1 next MLE/lemma5", "mprove/src/state_continuity.rs"),
        ("shift", "T;64bit source words; routing selectors", "BinaryRouter shift outputs consume VS claim and reduce to source/selector claims; paper5.4", "mprove/src/memwire_stages.rs"),
        ("store", "T; four width cases;three low address bits", "BinaryRouter subword store consumes RAM increment claim; paper5.4", "mprove/src/memwire_stages.rs"),
        ("shout", "T;ROM address bits6;one-hot support", "BinaryShout lookup and exact-one refinement, consuming bytecode/register-index/selectors; paper4.4,5.5step6", "mprove/src/memstages.rs"),
        ("assemble", "source claim/component geometry; actual claim count UNKNOWN", "lift all remaining claims and batch into one evaluation; paper5.2,5.5step7", "mprove/src/c3.rs"),
        ("pcs", "packed F128 slots;S149;rho1/8;source-derived dims", "Mosaic batch+ring switching+one Ligerito evaluation; paper5.2", "mprove/src/pcs.rs"),
        ("rom_open", "ROM key/table geometry", "current separate preprocessed ROM evaluation; literal-one-total-evaluation gap stays open", "mprove/src/c3.rs"),
        ("ram0_open", "initial memory key/table geometry", "current separate preprocessed RAM0 evaluation; literal-one-total-evaluation gap stays open", "mprove/src/c3.rs"),
        ("serialize", "actual proof bytes UNKNOWN pending proof completion", "canonical proof encoding; no paper separate timing row", "mprove/src/wire.rs"),
        ("cli_tail_selfverify_io", "native internal verification/file writes", "outside paper proving-only stopwatch", "mprove/src/bin/magnetar-prove.rs")]
    historical = list(csv.DictReader((ROOT / "benches/after-vsouter/stages.csv").open()))
    values = {int(r["point_log2_t"]): float(r["seconds"]) for r in historical
              if r["guest"] == "verify-scale" and r["stage"] == "vs:outer"}
    raw_ratio = values[16] / values[14]
    rc3 = (OUT / "historical-rc3-Cargo.toml").read_text()
    if not re.search(r"(?m)^opt-level\s*=\s*3\s*$", rc3):
        raise ValueError("rc3 opt3 source not confirmed")
    sources = [ROOT / "crates" / path for _, _, _, path in stages]
    sources += [ROOT / "Cargo.toml", ROOT / "Cargo.lock", ROOT / "crates/mpcs/src/params.rs",
                ROOT / "benches/after-vsouter/stages.csv", ROOT / "benches/after-vsouter/summary.csv",
                ROOT / "benches/c3-scale-20261020/table.md", ROOT / "CHECK-DISPUTE.md",
                OUT / "historical-rc3-Cargo.toml", Path('/home/agent/inputs/sources/magnetar-2026-2423.txt')]
    ledger = {"kind": "evidence", "baseline_source": "f1b9fcf3122136e84f94ad21f80607b042316412",
        "actual_parameters": {"queries": 149, "rate": "1/8", "established_security_bits": 0,
            "per_level_query_bits_conditional": 149 * math.log2(16/9),
            "ten_level_union_bits_conditional": 149 * math.log2(16/9) - math.log2(10)},
        "trace": trace, "relations": rel, "witness": witness, "mosaic": mosaic,
        "mosaic_source_line": mosaic_line, "components": components,
        "work_unit_scope": "logical geometry; not measured arithmetic operation counts; F256 multiply counts UNKNOWN",
        "paper": {"version": "mounted revised2026-10-15 Magnetar ePrint2026/2423", "url": "https://eprint.iacr.org/2026/2423.pdf",
            "text_sha256": identity('/home/agent/inputs/sources/magnetar-2026-2423.txt')["sha256"], "pdf_sha256": "UNKNOWN; PDF bytes not mounted",
            "printed_pages": {"Mosaic": [26, 27, 28], "VirtualSpartan": [28, 29, 30], "Router": [30, 31, 32], "Construction3": [33,34], "setup": [35], "tables2and3": [36,37]},
            "hardware": "12M4Max performance cores;128GiB;single prover;median3afterwarmup;120bit proven proximity regime",
            "fibonacci_e20_cycles_per_s": 7540000, "fibonacci_e22_cycles_per_s": 8730000,
            "fibonacci_e20_proof_s_derived_from_rounded_rate": (1 << 20) / 7540000,
            "stage_stopwatches": "UNKNOWN; paper does not publish per-stage CPU/RSS stopwatch data",
            "scope": "proof-only rate versus end-to-end rate separate; baseline runs fill>=98.8%;our trace69.87%active"},
        "stage_models": [{"stage": s, "source_work_units": w, "paper_model": m, "code": "crates/" + c,
                          "wall_s": "UNKNOWN; run pending", "cpu_s": "UNKNOWN; run pending",
                          "stage_peak_rss_exact": "UNKNOWN; only samples planned"} for s, w, m, c in stages],
        "diagnosis_independent_lines": {
            "rc3_opt_level3": {"source": "112c26573e242ca91f60ab1f885e1ca956c6faac:Cargo.toml", "opt_level": 3,
                "artifact": identity(OUT/'historical-rc3-Cargo.toml'), "binary_compiler_hardware": "UNKNOWN; source configuration only"},
            "outer_1_92": {"workload": "historical verify-scale;seed_a2640/10576;retired15867/63483;T2^14/2^16",
                "seconds_by_logT": values, "raw_fourfold_step_ratio": raw_ratio,
                "doublings": 2, "per_true_doubling": raw_ratio ** 0.5,
                "historical_hardware_description": "32core Ryzen;16GiB cgroup;shared/noisy host;exact CPU quota UNKNOWN",
                "source_commit_binary_elf_seed_sha256_binding": "UNKNOWN;cannot attribute to exact22a rc3",
                "dispute": "c309bb08b9af unresolved;this arithmetic is not referee ruling"},
            "roughly_1000x": {"status": "UNBOUND historical diagnosis", "exact_source_workload_hardware_stopwatch": "UNKNOWN",
                "not_confirmed_by_new_different_host_point": True},
            "current_vs_paper": {"status": "UNKNOWN; native proof pending; only descriptive ratios allowed later",
                "controlled_speedup": "UNESTABLISHED; different source/hardware/security/occupancy/stopwatch"}},
        "source_identities": [identity(p) for p in dict.fromkeys(sources)]}
    print(json.dumps(ledger, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
