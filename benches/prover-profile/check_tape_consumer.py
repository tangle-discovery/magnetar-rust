#!/usr/bin/env python3
"""Freeze and check the private Tape consumer. Never launches a full-E20 proof."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

REPO = Path(__file__).resolve().parents[2]
DEFAULT = REPO / "artifacts/prover-rate/d/tape-consumer-resume/checked"
TESTS = {
    "full_domain_tape_and_exact_source_points_on_real_generated_cpu",
    "full_claim_points_roots_and_final_messages_fail_closed",
    "individual_length_valid_padding_and_off_read_obligations_reject",
    "long_public_output_and_halted_tail_preserve_full_tape",
    "exact_current_producer_tape_and_scan_endpoints_round_trip",
    "actual_earlier_mosaic_root_opens_exact_source_residuals_but_a1_remains_open",
    "proof_codec_full_high_limbs_exact_degrees_and_hostile_lengths",
    "real_c3_transcript_producer_endpoints_lower_without_activation",
}
MARKERS = [
    "TAPE CONSUMER LOCAL CODEC 14608bytes exact degree3/7 fullF256",
    "PRODUCER ENDPOINTS tape=2 auxiliary=63 scan=18 source=744",
    "SOURCE PCS OPENED 372 exact residuals; a1 register11 production edge OPEN;",
    "ACTUAL C3 ENDPOINTS logT=6 retired=36 proof=474564 VK=155 Tape=2 VS-Tape=1 aux=63 scan=18 source=1116; activation NONE",
]


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def freeze():
    names = subprocess.check_output([
        "git", "ls-files", "-z", "Cargo.toml", "Cargo.lock", ".cargo", "crates", "vendor"
    ], cwd=REPO).decode().split("\0")
    names += [str(p.relative_to(REPO)) for p in (REPO / "crates/mprove/src/tape_consumer").glob("*.rs")]
    names += ["crates/mprove/src/tape_consumer.rs", "crates/mprove/tests/tape_consumer_props.rs",
              "benches/prover-profile/check_tape_consumer.py"]
    return {name: sha(REPO / name) for name in sorted(set(names)) if name}


def assess(directory, receipt=None):
    receipt = receipt or json.loads((directory / "receipt.json").read_text())
    for name, digest in receipt["source_files"].items():
        if sha(REPO / name) != digest:
            raise ValueError("source identity changed: " + name)
    if sha(Path(receipt["native_binary"])) != receipt["native_sha256"]:
        raise ValueError("native binary identity changed")
    log = directory / receipt["native_log"]
    if sha(log) != receipt["native_log_sha256"]:
        raise ValueError("native log identity changed")
    text = log.read_text()
    actual = set(re.findall(r"^test ([a-z0-9_]+) \.\.\.", text, re.M))
    if actual != TESTS or "test result: ok. 8 passed; 0 failed;" not in text:
        raise ValueError("native test coverage/result incomplete")
    for marker in MARKERS:
        if marker not in text:
            raise ValueError("missing native observation: " + marker)
    packet = json.loads((directory / "packet/packet.json").read_text())
    if (packet["tape_count"], packet["auxiliary_count"], packet["scan_count"],
            packet["log_t"], packet["retired"]) != (2, 63, 18, 6, 36):
        raise ValueError("actual producer packet geometry changed")
    for name, digest in receipt["packet_files"].items():
        if sha(directory / name) != digest:
            raise ValueError("packet identity changed: " + name)
    if packet["vs_tape_count"] != 1 or len(packet["reductions"]) != 3 or any(len(r["source_claims"]) != 372 for r in packet["reductions"]):
        raise ValueError("source endpoint coverage incomplete")
    return {
        "classification": "verified conditional reduction, not C3 activation or full security",
        "native_scenario_groups": 8, "producer_tape": 2, "VS_incoming_tape": 1, "producer_auxiliary": 63,
        "scan_endpoints": 18, "source_claims_per_call": 372,
        "new_degree_schedules": [3, 7], "new_rounds_each": "logT",
        "conditional_error_per_call": "(11*logT+1)/2^256 before source/PCS/NI composition",
        "a1_register11_third_read": "OPEN",
        "legacy_equal_size_source_alias": "reject; exact indexed root adapter required",
        "C3_activation": "NONE", "full_system_established_bits": 0,
        "target_bits": 120, "full_E20_launched": 0, "field_counts": "UNKNOWN",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT)
    parser.add_argument("--assess", action="store_true")
    args = parser.parse_args()
    out = args.out.resolve()
    if args.assess:
        result = assess(out)
        print(json.dumps(result, sort_keys=True))
        print("TAPE CONSUMER CHECK PASS; conditional only; full-system/authentication OPEN")
        return
    out.mkdir(parents=True, exist_ok=True)
    environment = dict(os.environ, RUSTC_WRAPPER="", MAGNETAR_THREADS="2")
    for key in list(environment):
        if key.startswith("MAGNETAR_") and key != "MAGNETAR_THREADS":
            del environment[key]
    cargo = shutil.which("cargo") or "/opt/cache/cargo/bin/cargo"
    environment["PATH"] = str(Path(cargo).parent) + os.pathsep + environment["PATH"]
    commands = []

    def run(argv, log):
        start = time.monotonic()
        p = subprocess.run([str(x) for x in argv], cwd=REPO, env=environment,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (out / log).write_bytes(p.stdout)
        commands.append({"argv": [str(x) for x in argv], "cwd": str(REPO),
                         "exit": p.returncode, "diagnostic_wall_s": time.monotonic() - start,
                         "log": log})
        write(out / "commands.json", commands)
        if p.returncode:
            raise RuntimeError(f"{log}: exit {p.returncode}; exact output retained")
        return p.stdout.decode()

    frozen = freeze()
    build = run([cargo, "test", "--release", "--offline", "--locked", "-p", "mprove",
                 "--test", "tape_consumer_props", "--no-run", "--message-format=json"], "build.log")
    artifacts = []
    for line in build.splitlines():
        if not line.startswith("{"):
            continue
        data = json.loads(line)
        if data.get("reason") == "compiler-artifact" and data.get("target", {}).get("name") == "tape_consumer_props":
            if data.get("executable"):
                artifacts.append(data["executable"])
    if len(artifacts) != 1:
        raise ValueError("expected exactly one test executable")
    binary = Path(artifacts[0])
    native_sha = sha(binary)
    environment["MAGNETAR_TAPE_CONSUMER_PACKET_DIR"] = str(out / "packet")
    run([binary, "--test-threads=1", "--nocapture"], "native.log")
    if freeze() != frozen or sha(binary) != native_sha:
        raise ValueError("source/binary changed during validation")
    receipt = {
        "kind": "evidence", "source_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip(),
        "source_files": frozen, "native_binary": str(binary), "native_sha256": native_sha,
        "native_log": "native.log", "native_log_sha256": sha(out / "native.log"),
        "packet_files": {str(p.relative_to(out)): sha(p) for p in sorted((out / "packet").iterdir())},
        "rustc": run(["rustc", "-vV"], "rustc.log"),
        "environment": {"MAGNETAR_THREADS": "2", "RUSTC_WRAPPER": ""},
        "maximum_trace_rows": 4096, "full_E20_launched": 0,
        "scope": "diagnostic correctness/authentication interface checks; no rate or field-call claim",
    }
    write(out / "receipt.json", receipt)
    result = assess(out)
    write(out / "assessment.json", result)
    controls = {"complete_native_packet": "PASS"}
    degraded = (out / "native.log").read_text().replace(MARKERS[1], "OMITTED_ENDPOINT_OBSERVATION")
    (out / "degraded.log").write_text(degraded)
    bad = dict(receipt, native_log="degraded.log", native_log_sha256=sha(out / "degraded.log"))
    try:
        assess(out, bad)
    except ValueError as error:
        controls["missing_endpoint_marker"] = "REJECT: " + str(error)
    else:
        raise AssertionError("degraded packet passed")
    bad = dict(receipt, source_files={**frozen, "crates/mprove/src/tape_consumer.rs": "00" * 32})
    try:
        assess(out, bad)
    except ValueError as error:
        controls["wrong_source_identity"] = "REJECT: " + str(error)
    else:
        raise AssertionError("wrong source passed")
    write(out / "calibration.json", controls)
    print(json.dumps(result, sort_keys=True))
    print("TAPE CONSUMER CHECK PASS; conditional only; full-system/authentication OPEN")


if __name__ == "__main__":
    main()
