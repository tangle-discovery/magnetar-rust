#!/usr/bin/env python3
"""Frozen-source witness census and historical arithmetic; no Rust toolchain.

The output is source evidence, never a fresh native profile. The existing
geometry emulator is loaded from the requested immutable git object and its
constants checked against that object's layout.rs. Dynamic nnz and achieved
parallelism remain UNKNOWN until witness_census runs natively.
"""
import argparse
import csv
import hashlib
import io
import json
import math
from pathlib import Path
import re
import subprocess

MAIN = "9a945f651e3b2f2e1b1e78901c497ea10b9872e5"
RC3 = "112c26573e242ca91f60ab1f885e1ca956c6faac"


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args])


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def doubling(old, new, old_log, new_log):
    if not (new_log > old_log and math.isfinite(old) and math.isfinite(new)
            and old > 0 and new > 0):
        raise ValueError("positive finite times and increasing exponents required")
    return (new / old) ** (1 / (new_log - old_log))


def audit(repo, source):
    source = git(repo, "rev-parse", source + "^{commit}").decode().strip()
    pins = {}

    def read(path, rev=source):
        b = git(repo, "show", f"{rev}:{path}")
        pins[f"{rev}:{path}"] = digest(b)
        return b.decode()

    configs = {}
    for rev in [source, RC3]:
        manifest = read("Cargo.toml", rev)
        section = manifest.split("[profile.release]", 1)[1].split("\n[", 1)[0]
        configs[rev] = {"release_source": section.strip(),
                        "cargo_config": read(".cargo/config.toml", rev),
                        "native_binary_sha256": "UNKNOWN",
                        "actual_build_flags": "UNKNOWN"}
        if not re.search(r"(?m)^opt-level\s*=\s*3\s*$", section):
            raise ValueError("release source no longer declares opt-level=3")

    layout_source = read("crates/marith/src/layout.rs")
    geometry_source = read("scripts/witness-diet/geom.py")
    ns = {"__name__": "frozen_witness_geometry"}
    exec(compile(geometry_source, f"{source}:geom.py", "exec"), ns)
    for key in ["FETCH_FIXED_W", "ALU_WIDTH", "FLAGS_WIDTH"]:
        match = re.search(rf"pub const {key}: u32 = (\d+);", layout_source)
        if not match or ns[key] != int(match[1]):
            raise ValueError(f"geometry emulator {key} differs from layout source")
    shapes = []
    for a in [6, 12, 22, 30]:
        segs, end, w = ns["layout"](a, 20)
        subcubes = ns["seg_subcubes"](segs)
        windows = sum(((c + (1 << k) + 127) // 128 - c // 128)
                      for _, c, k in subcubes)
        direct = [s for s in segs if s["name"] not in ns["VIRTUAL"]]
        q, s, rw = 1 << 20, 20, (w + 127) // 128
        shapes.append(dict(
            scope="source_model_for_q_2^20_not_a_run", a_rom=a, q=q,
            exact_witness_bits_per_row=sum(x["width"] for x in segs),
            direct_exact_bits_per_row=sum(x["width"] for x in direct),
            virtual_exact_bits_per_row=sum(x["width"] for x in segs
                                           if x["name"] in ns["VIRTUAL"]),
            owned_bits_per_row=sum(x["span"] for x in segs), packed_end=end,
            w_vars=w, m=2*w, packed_w_bytes=q*rw*16,
            nonpadding_subcubes=len(subcubes), nnz="UNKNOWN",
            fused_accum_scan_word_visits_upper=(s-1)*q*rw,
            two_boundary_fold_word_visits_upper=2*q*rw,
            segment_fold_word_visits_upper=q*windows,
            fused_instance_pair_rows_materialized=2*sum(q >> (k+1) for k in range(1,s)),
            fused_ra_rb_bytes_per_worker=2*w*32,
            trace_aux_bytes_source_model=q*(3*6+2*30+3*64+16),
            trace_state_out_word_bytes_source_model=q*8,
            trace_pack_row_byte_visits=q*w,
            achieved_parallelism="UNKNOWN"))

    stages = list(csv.DictReader(io.StringIO(read("benches/after-vsouter/stages.csv"))))
    by_k = {int(r["point_log2_t"]): float(r["seconds"]) for r in stages
            if r["guest"] == "verify-scale" and r["stage"] == "vs:outer"}
    summary = list(csv.DictReader(io.StringIO(read("benches/after-vsouter/summary.csv"))))
    native = read("benches/after-vsouter/logs/verify-scale.16.log")
    if "4.482 s" not in native:
        raise ValueError("historical native log no longer supports 4.482 s")
    history = {"scope": "recomputed_from_inherited_receipts_not_rerun",
               "artifact_introduction_commit": git(repo, "log", "-1", "--format=%H", source,
                    "--", "benches/after-vsouter/stages.csv").decode().strip(),
               "measured_source_commit": "UNKNOWN", "binary_sha256": "UNKNOWN",
               "host_exact": "UNKNOWN", "stage_wall_s": by_k,
               "step_14_to_16": by_k[16]/by_k[14], "doublings": 2,
               "per_doubling_14_to_16": doubling(by_k[14],by_k[16],14,16),
               "summary_rows": summary, "referee_dispute": "c309bb08b9af OPEN"}
    # These statements are inherited handoff figures, not rebound experiments.
    # The two different numerators intentionally expose cycle/s vs Mcycle/s.
    handoff_arithmetic = {
        "scope": "arithmetic_only_on_inherited_handoff_figures",
        "rc2_e20_1127_955s_padded_cycles_per_s": (1 << 20)/1127.955,
        "rc2_e20_paper_fib_7_54M_ratio_different_hosts": 7.54e6/((1 << 20)/1127.955),
        "rc125_e21_2341_4s_padded_cycles_per_s": (1 << 21)/2341.4,
        "rc125_e21_2341_4s_retired_cycles_per_s": 1465017/2341.4,
        "paper_7_2M_over_reported_948_to_1203_cycles_per_s_different_hosts":
            [7.2e6/1203, 7.2e6/948],
        "same_source_input_hardware_gain": "UNKNOWN"}
    read("handoff.md")
    read("CHECK-DISPUTE.md")
    # Directory names are inherited benchmark labels, not release bindings.
    # Preserve the actual header T when an old row used --cycles as numerator.
    mismatches = []
    for row in csv.DictReader(io.StringIO(read("benches/c3-rc14/summary.csv"))):
        actual = 1 << int(row["log2_proof_t"])
        flag = int(row["cycles"])
        if actual != flag:
            mismatches.append(dict(guest=row["guest"], cycles_flag=flag,
                actual_padded_q=actual, retired=int(row["retired"]),
                prove_ms=int(row["prove_ms"]),
                actual_padded_cycles_per_s=actual*1000/int(row["prove_ms"]),
                flag_numerator_inflation=flag/actual))
    for p in ["crates/mspartan/src/sparse_outer.rs", "crates/mspartan/src/zbits.rs",
              "crates/mspartan/src/virtual.rs", "crates/mprove/src/protocol3.rs"]:
        read(p)
    return dict(kind="source_evidence", source=source, release_configs=configs,
                shapes=shapes, historical=history, handoff_arithmetic=handoff_arithmetic,
                inherited_c3_rc14_label_not_22a_release_numerator_mismatches=mismatches,
                source_blob_sha256=pins, fresh_native_stage_measurement="UNKNOWN")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    p.add_argument("--source", default=MAIN)
    a = p.parse_args()
    print(json.dumps(audit(a.repo, a.source), indent=2, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
