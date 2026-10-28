#!/usr/bin/env python3
"""Check a retained native profile without trusting its complete flag.

This validates attribution and artifact identities, not cryptographic validity.
Run the separate verifier for that. RSS is sampled process residency, and CPU
at stage boundaries remains an asynchronous process-tick estimate.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path


STAGES = "build_vs prove_vs twist_regs twist_ram tape scan state shift store shout assemble pcs rom_open ram0_open serialize".split()


def finite_number(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def audit(directory, proof):
    report = json.loads((directory / "report.json").read_text())
    events = json.loads((directory / "events.json").read_text())
    identity = json.loads((directory / "identity.json").read_text())
    errors = []

    def require(condition, reason):
        if not condition:
            errors.append(reason)

    require(report.get("exit") == 0, "native child did not exit successfully")
    require(report.get("complete") is True, "sampler did not report completion")
    require([e.get("label") for e in events if e.get("label") in STAGES] == STAGES,
            "native top-level stage order/count is incomplete or duplicated")
    require(bool(events) and events[0].get("label") == "guest_exec", "missing first setup/guest boundary")
    require(bool(events) and events[0].get("native_wall_s") is None,
            "first native start marker was misinterpreted as elapsed time")
    rows = report.get("stages", [])
    require([r.get("stage") for r in rows if r.get("stage") in STAGES] == STAGES,
            "report stage order/count differs from native boundaries")
    for row in rows:
        fields = ["receipt_wall_s", "cpu_s_estimate", "observed_threads_max"]
        # Sub-millisecond verifier markers can arrive after /proc no longer
        # has RSS fields. Keep those values UNKNOWN; the required stage RSS
        # coverage here is the proving pipeline plus combined CLI setup.
        if row.get("stage") in STAGES or row.get("stage") == "cli_setup_and_guest_exec":
            fields += ["local_sampled_total_rss_kib", "cumulative_hwm_kib"]
        for field in fields:
            require(finite_number(row.get(field)), f"{row.get('stage')}: missing/nonfinite/negative {field}")
        if row.get("stage") != "cli_setup_and_guest_exec":
            require(finite_number(row.get("native_wall_s")), f"{row.get('stage')}: missing native elapsed")
    for field in ("full_cli_wall_s", "full_cli_cpu_s", "full_cli_ru_maxrss_kib", "unattributed_tail_wall_s"):
        require(finite_number(report.get(field)), f"missing/nonfinite/negative {field}")
    if report.get("capture_version", 0) >= 3:
        native, drain = report.get("native_cli_wall_s"), report.get("observer_drain_s")
        require(finite_number(native), "missing/nonfinite/negative native process elapsed")
        require(finite_number(drain), "missing/nonfinite/negative observer drain")
        if finite_number(native) and finite_number(drain) and finite_number(report.get("full_cli_wall_s")):
            require(abs(native + drain - report["full_cli_wall_s"]) < 1e-6,
                    "native elapsed and observer drain do not reconcile")
    header = report.get("proof") or {}
    require(header.get("log2_t") == report.get("expected_log_t"), "actual trace exponent differs from requested profile scale")
    require(type(header.get("retired")) is int and 0 < header["retired"] <= 2 ** header.get("log2_t", -1),
            "invalid retired versus padded trace length")
    data = proof.read_bytes()
    require(len(data) >= 16 and data[:4] == b"MAGP", "proof file lacks native header")
    require(header.get("sha256") == hashlib.sha256(data).hexdigest() and header.get("bytes") == len(data),
            "retained proof identity differs from measured output")
    if len(data) >= 16:
        require(header.get("log2_t") == int.from_bytes(data[8:12], "little") and
                header.get("retired") == int.from_bytes(data[12:16], "little"), "retained header differs from report")
    require(identity.get("source_commit", {}).get("exit") == 0, "source identity unavailable")
    require(bool(identity.get("identities")), "binary/input hashes unavailable")
    numbers = [r.get("receipt_wall_s") for r in rows]
    if all(finite_number(x) for x in numbers) and finite_number(report.get("unattributed_tail_wall_s")):
        residual = sum(numbers) + report["unattributed_tail_wall_s"] - report["full_cli_wall_s"]
        require(abs(residual) < 1e-6, f"receipt timeline does not reconcile: {residual}")
    result = dict(verdict="PROFILE_DATA_ACCEPT" if not errors else "PROFILE_DATA_REJECT", errors=errors,
                  cryptographic_verification="SEPARATE_REQUIRED", source=identity.get("source_commit"),
                  native_cli_wall_s=report.get("native_cli_wall_s"),
                  observer_drain_s=report.get("observer_drain_s"),
                  full_cli_wall_s=report.get("full_cli_wall_s"), full_cli_cpu_s=report.get("full_cli_cpu_s"))
    print(json.dumps(result, allow_nan=False))
    return 0 if not errors else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--proof", required=True, type=Path)
    args = parser.parse_args()
    try:
        return audit(args.directory, args.proof)
    except (OSError, ValueError, TypeError, KeyError, OverflowError) as error:
        print(json.dumps(dict(verdict="PROFILE_DATA_REJECT", errors=[str(error)])))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
