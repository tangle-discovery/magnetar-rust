#!/usr/bin/env python3
"""Read-only memory geometry/source census. No prover timing or acceptance verdict.

The address JSON is an optional diagnostic export, not a trusted proof input:
{"read_addrs": [[...]], "write_addrs": [...], "incs": [...]}.
All lists must contain exactly T padded rows. Retired architectural instructions
are reported separately and never used to pretend padding work was skipped.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

UNKNOWN = "UNKNOWN"
FILES = [
    "crates/mprove/src/c3.rs", "crates/mprove/src/memwire.rs",
    "crates/mprove/src/memwire_stages.rs", "crates/mprove/src/memstages.rs",
    "crates/mprove/src/memstages_stages.rs", "crates/mprove/src/pcs.rs",
    "crates/marith/src/layout.rs", "crates/mmem/src/dep/mle.rs",
    "crates/mmem/src/dep/field.rs", "crates/mmem/src/onehot.rs",
    "crates/mmem/src/twist.rs", "crates/mhash/src/transcript.rs",
    "docs/SOUNDNESS.md", "Cargo.toml", "Cargo.lock",
]


def block_count(t):
    if t < 256:
        return 1
    nb = min(64, t // 256)
    chunk = (t + nb - 1) // nb
    return sum(b * chunk < t for b in range(nb))


def twist_geometry(a, d, p, t):
    if a % d:
        raise ValueError("address components must divide a")
    bits = ((p + 1) * d * (1 << (a // d)) + 64) * t
    return {"a": a, "d": d, "p": p, "w": a // d,
            "cells": 1 << a, "padded_T": t,
            "aux_logical_bits": bits, "aux_packed_payload_bytes": (bits + 7) // 8,
            "onehot_components": (p + 1) * d,
            "identity_sumchecks": 2 * (p + 1),
            "identity_product_terms": 2 * (p + 1) + 1,
            "full_word_history_reference_only_bytes": (1 << a) * t * 8,
            "production_full_history_materialized": False}


def address_work(obj, a, t):
    reads, writes, incs = obj["read_addrs"], obj["write_addrs"], obj["incs"]
    if not reads or len(writes) != t or len(incs) != t:
        raise ValueError("address export must contain T writes/increments and reads")
    if any(type(x) is not int or x < 0 or x >= (1 << a) for x in writes):
        raise ValueError("write address outside configured geometry")
    if any(type(x) is not int or x < 0 or x >= (1 << 64) for x in incs):
        raise ValueError("increment outside u64")
    w = len(set(writes))
    # These are structural work counts, not executed multiplication counts.
    nz = sum(x != 0 for x in incs)
    rows = []
    for addrs in [*reads, writes]:
        if len(addrs) != t or any(type(x) is not int or x < 0 or x >= (1 << a) for x in addrs):
            raise ValueError("read address export malformed")
        r = len(set(addrs))
        pull = w <= r
        rows.append({"distinct_reads_R": r, "distinct_writes_W": w,
                     "mode": "pull" if pull else "push",
                     "kernel_entries_per_address_round": r * w,
                     "kernel_payload_bytes": 16 * r * w,
                     "kernel_entry_fills_all_address_rounds": a * r * w,
                     "prefix_loop_visits_per_address_round": t * w if pull else 2 * nz * r,
                     "prefix_nonzero_write_rows": nz,
                     "block_count": block_count(t),
                     "block_delta_and_offset_payload_bytes": 64 * block_count(t) * min(r, w)})
    return rows


def source_census(root):
    sources = {p: (root / p).read_bytes() for p in FILES}
    digests = {p: hashlib.sha256(b).hexdigest() for p, b in sources.items()}
    texts = {p: b.decode() for p, b in sources.items()}
    mw = texts["crates/mprove/src/memwire.rs"]
    consts = {}
    for name in ["REGS_A", "REGS_D", "RAM_A", "RAM_D"]:
        m = re.search(r"pub const " + name + r": usize = (\d+);", mw)
        if not m:
            raise ValueError("missing source constant: " + name)
        consts[name] = int(m.group(1))
    # Exact anchors make changed source visible. They are observations, not a
    # completeness proof for the audit or a cryptographic correctness checker.
    needles = {
        "memory_field_alias": ("crates/mprove/src/memwire.rs", "pub(crate) type K = u128;"),
        "memory_challenge": ("crates/mprove/src/memwire.rs", "tr.challenge_field(d).0"),
        "codec_subfield_only": ("crates/mprove/src/memwire.rs", '"non-canonical field element"'),
        "kernel_matrix": ("crates/mprove/src/memwire.rs", "let mut eh = vec![0u128; r_n * w_n]"),
        "store_fold_all_rows": ("crates/mprove/src/memwire_stages.rs", "xfold = (0..nc)"),
        "fold_retains_capacity": ("crates/mmem/src/dep/mle.rs", "table.truncate(half)"),
        "all_segments_enumerated": ("crates/marith/src/layout.rs", "for spec in &self.segs"),
        "ram_cell_zero_rejection": ("crates/mprove/src/c3.rs", "makes RAM cell 0 nonzero"),
        "late_cm_g_absorb": ("crates/mprove/src/pcs.rs", "ts.absorb_bytes(dom::PCS, &cm_g)"),
    }
    anchors = {}
    for key, (path, needle) in needles.items():
        lines = texts[path].splitlines()
        matches = [i for i, line in enumerate(lines) if needle in line]
        if not matches:
            raise ValueError("source anchor changed or absent: " + key)
        anchors[key] = {"path": path, "line": matches[0] + 1,
                        "excerpt": "\n".join(lines[max(0, matches[0] - 2):matches[0] + 3])}
    canonical = json.dumps(digests, sort_keys=True, separators=(",", ":")).encode()
    return consts, digests, hashlib.sha256(canonical).hexdigest(), anchors


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source-root", type=Path, default=Path(__file__).resolve().parents[1])
    ap.add_argument("--log-t", type=int, default=20)
    ap.add_argument("--output-bytes", type=int, default=8)
    ap.add_argument("--retired", type=int)
    ap.add_argument("--address-json", type=Path)
    args = ap.parse_args()
    if not 0 <= args.log_t <= 24:
        ap.error("log-t must be in 0..24")
    t = 1 << args.log_t
    if not 0 <= args.output_bytes <= min(1 << 20, 8 * t):
        ap.error("output bytes outside supported ABI capacity")
    if args.retired is not None and not 0 <= args.retired <= t:
        ap.error("retired must be in 0..T")
    root = args.source_root.resolve()
    c, hashes, digest, anchors = source_census(root)
    head = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
    l2 = 1 << (max(1, args.output_bytes) - 1).bit_length()
    q = l2.bit_length() - 1
    result = {"kind": "source-geometry-evidence", "head": head, "source_files_sha256": hashes,
              "source_census_sha256": digest, "source_anchors": anchors,
              "wall_s": UNKNOWN, "cpu_s": UNKNOWN, "rss_kib": UNKNOWN,
              "actual_parallelism": UNKNOWN, "configured_parallelism": UNKNOWN,
              "retired_architectural": args.retired if args.retired is not None else UNKNOWN,
              "padded_virtual_T": t, "halted_padding_rows": UNKNOWN,
              "note": "Geometry only; retired architectural count does not identify virtual padding.",
              "regs": twist_geometry(c["REGS_A"], c["REGS_D"], 2, t),
              "ram": twist_geometry(c["RAM_A"], c["RAM_D"], 1, t),
              "scan": twist_geometry(1, 1, 1, t),
              "tape": {"output_bytes_scenario": args.output_bytes, "log_l2": q,
                       "packed_aux_payload_bytes": (592 + 16 * q) * t // 8 + l2,
                       "field_bookkeeping_payload_bytes": 12 * t * 16,
                       "eqm_components": q, "eqm_bits_per_component": 16 * t},
              "store": {"xfold_initial_payload_bytes": 64 * t * 16,
                        "xfold_row_allocations": t,
                        "xfold_retained_entries_per_row_until_drop": 64,
                        "cache_includes_disabled_store_rows": True,
                        "loop_domains": "h=4,u=128,a=8; j covers padded T"},
              "state": {"input_byte_payload": 33 * t, "column_copy_byte_payload": 33 * t,
                        "packed_field_payload_bytes": 16 * t, "unit_claims": 33},
              "shift": {"rounds": 21 + args.log_t, "routing_candidates": 4 * 64,
                        "full_128T_field_cache_materialized": False}}
    if args.address_json:
        raw = args.address_json.read_bytes()
        result["address_export_sha256"] = hashlib.sha256(raw).hexdigest()
        result["ram"]["sparse_kv_work"] = address_work(json.loads(raw), c["RAM_A"], t)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
