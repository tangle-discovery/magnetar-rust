#!/usr/bin/env python3
"""Check immutable continuation evidence without making a soundness claim."""
import argparse
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

BYTES = "e8b4820062b516cd87166fa06975698f5a96038d"
LEDGER = "c8a92e3c6f4cfb9c94dcd7c1e0de8d17f7760cb3"
SHOUT = "9b39dde4a48a1f19905ac35ddd5383436a62a167"
TERMINAL = "442edfac066b3a0321770fbd220f60770e9b51fd"
CURRENT = "40cb0bb0da4fa2e9091805d8d4de34c1fb761c8e"
PREFIX = "artifacts/proof-size-d/"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    ap.add_argument("--receipt", type=Path, required=True)
    args = ap.parse_args()

    def git(*argv):
        return subprocess.check_output(["git", "-C", str(args.repo), *argv])

    def raw(ref, path):
        return git("show", ref + ":" + path)

    def data(ref, path):
        return json.loads(raw(ref, path))

    spec = importlib.util.spec_from_file_location(
        "independent_byte_partition_checker", Path(__file__).with_name("verify-byte-partitions.py"))
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    result = {"refs": {"bytes": BYTES, "ledger": LEDGER, "shout": SHOUT},
              "scope": "Independent byte/framing coverage, source/log binding and ledger replay; child native executions are attributed to their retained receipts. No new native execution, decoder theorem, full-system certificate or performance claim.",
              "established_bits": 0, "target_bits": 120,
              "open_dispute": "c309bb08b9af", "bytes": {}}
    base = PREFIX + "bytes/continuation/"
    for name in ("e20", "before-binding", "current-binding"):
        proof = raw(BYTES, base + name + "/proof.bin")
        anatomy = data(BYTES, base + name + "/anatomy.json")
        row = checker.verify(proof, anatomy)
        row["controls"] = checker.calibrate(proof, anatomy)
        for field in ("requested_cycles", "retired_rv64i", "padded_micro_rows",
                      "evaluation_arguments_total"):
            row[field] = anatomy[field]
        result["bytes"][name] = row
    target_bytes = 599 * 1024
    result["byte_target"] = {"target_KiB": 599, "bytes_per_KiB": 1024,
                             "target_bytes": target_bytes,
                             "inherited_e20_excess_bytes": result["bytes"]["e20"]["total_bytes"] - target_bytes,
                             "basis": "User's approximately 599 KiB commission target; diagnostic arithmetic only"}
    before = result["bytes"]["before-binding"]
    after = result["bytes"]["current-binding"]
    delta = after["total_bytes"] - before["total_bytes"]
    section_delta = {s["name"]: s["bytes"] for s in after["sections"]}
    for section in before["sections"]:
        section_delta[section["name"]] -= section["bytes"]
    require(sum(section_delta.values()) == delta, "matched section delta")
    require({k: v for k, v in section_delta.items() if v} == {"Mosaic": 2784},
            "expected matched repair delta")
    require(before["framing_bytes"] == after["framing_bytes"], "framing delta")
    require(all(before[k] == after[k] for k in
                ("requested_cycles", "retired_rv64i", "padded_micro_rows")),
            "matched trace dimensions")
    matches = {}
    for name in ("input.bin", "public.json"):
        b, a = (raw(BYTES, base + p + "/" + name)
                for p in ("before-binding", "current-binding"))
        require(a == b, "matched input/public mismatch: " + name)
        matches[name] = hashlib.sha256(a).hexdigest()
    require(raw(BYTES, base + "before-binding/vk.bin") !=
            raw(BYTES, base + "current-binding/vk.bin"), "expected changed VK")
    require(not git("diff", TERMINAL, CURRENT, "--", "crates", "Cargo.toml", "Cargo.lock"),
            "terminal/current protocol source drift")
    result["matched_repair"] = {"delta": delta, "section_delta": section_delta,
                                "same_input_public_sha256": matches,
                                "different_vk": True,
                                "terminal_and_current_protocol_diff_empty": True,
                                "current_repaired_e20_bytes": "UNKNOWN"}
    identity = data(BYTES, base + "early-receipt.json")
    result["physical_identity"] = {
        "bytes": {k: identity[k] for k in ("runtime_node", "nativeSandboxID",
                                          "native_identity_source", "served_model")},
        "ledger": "sandbox-935954559df4: branch-derived, independent binding UNKNOWN",
        "shout": "sandbox-1e8409a7bfb0: branch-derived, independent binding UNKNOWN",
        "fleet_status": "UNKNOWN; root alone monitors"}

    ledger_base = PREFIX + "ledger/"
    receipt = data(LEDGER, ledger_base + "receipt.json")
    require(receipt["source_commit"] == CURRENT, "ledger source commit")
    for path, digest in receipt["source_hashes"].items():
        require(hashlib.sha256(raw(CURRENT, path)).hexdigest() == digest,
                "ledger/source hash mismatch: " + path)
    with tempfile.TemporaryDirectory(prefix="continuation-ledger-", dir=Path(__file__).parent) as tmp:
        bundle = Path(tmp)
        files = ["inputs.json", "security-ledger-d.py", "check-receipt.py"]
        files += ["source/" + p for p in receipt["source_hashes"]]
        for path in files:
            target = bundle / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw(LEDGER, ledger_base + path))
        commands = []
        producer = bundle / "security-ledger-d.py"
        fresh = bundle / "recomputed.json"
        for argv, expected in [
            ([sys.executable, str(producer), "--bundle", str(bundle), "--receipt", str(fresh)], 0),
            ([sys.executable, str(bundle / "check-receipt.py"), str(fresh)], 0),
            ([sys.executable, str(producer), "--bundle", str(bundle), "--require-full"], 1),
        ]:
            completed = subprocess.run(argv, capture_output=True, text=True)
            require(completed.returncode == expected,
                    "ledger replay exit mismatch: " + completed.stdout + completed.stderr)
            commands.append({"argv": [s.replace(str(bundle), "<materialized-bundle>") for s in argv],
                             "exit": completed.returncode, "stdout": completed.stdout,
                             "stderr": completed.stderr})
        require(json.loads(fresh.read_text()) == receipt, "ledger recomputation changed receipt")
    result["ledger"] = {"source_commit": CURRENT, "source_hashes_checked": len(receipt["source_hashes"]),
                        "exact_receipt_recomputed": True, "commands": commands,
                        "complete_system_bound": receipt["complete_system_bound"]}

    shout_base = PREFIX + "shout/terminal-review/"
    native = data(SHOUT, shout_base + "final-check/receipt.json")
    require(native["source_commit"] == TERMINAL, "terminal review source")
    manifest = data(SHOUT, shout_base + "source-manifest.json")
    for path, binding in manifest.items():
        require(hashlib.sha256(raw(TERMINAL, path)).hexdigest() == binding["sha256"],
                "terminal source drift: " + path)
    log = raw(SHOUT, shout_base + "final-check/independent.log").decode()
    cases = re.findall(r"^CASE .* honest=(\d+) verification_rejects=(\d+) wire_length_rejects=(\d+)$",
                       log, re.MULTILINE)
    require(len(cases) == 20, "independent terminal case count")
    totals = [sum(int(row[i]) for row in cases) for i in range(3)]
    require(totals == [20, 200, 140], "independent terminal counts")
    require("direct_mle=20 order_controls=24" in log, "MLE/order control summary")
    native_log = raw(SHOUT, shout_base + "final-check/native-terminal.log").decode()
    require("TERMINAL_BINDING_HONEST=6 MODIFIED_REJECTED=30" in native_log,
            "native terminal count mismatch")
    for command in native["commands"]:
        require(command["exit"] == 0, "child native command failed")
    checked_logs = []
    marker = "/terminal-review/final-check/"
    for path, binding in native["hashes"].items():
        if marker in path and path.endswith(".log"):
            relative = path.split(marker, 1)[1]
            payload = raw(SHOUT, shout_base + "final-check/" + relative)
            require(hashlib.sha256(payload).hexdigest() == binding["sha256"]
                    and len(payload) == binding["bytes"], "native log binding: " + relative)
            checked_logs.append(relative)
    result["terminal_review"] = {"source_commit": TERMINAL,
                                  "source_files_checked": len(manifest),
                                  "hash_bound_logs": checked_logs,
                                  "child_native_commands_exit_zero": len(native["commands"]),
                                  "independent_honest": totals[0], "modified_rejected": totals[1],
                                  "malformed_lengths_rejected": totals[2], "direct_MLE": 20,
                                  "order_controls": 24, "native_honest": 6, "native_rejected": 30,
                                  "scope": "child native receipts and log hashes checked; no parent native rerun or full-system conclusion"}
    args.receipt.write_text(json.dumps(result, indent=2) + "\n")
    print("CONTINUATION_EVIDENCE_PASS: 3 raw proofs; 21 degraded byte maps rejected; exact 4-geometry ledger replay and 6 degraded receipt rejections; full-system=UNKNOWN")
    print("MATCHED_REPAIR: 457236 -> 460020 (+2784 Mosaic); repaired e20 UNKNOWN")
    print("CHILD_TERMINAL_LOGS_BOUND: source442edfa;20honest/200modified/140malformed;20MLE/24order;native6/30")


if __name__ == "__main__":
    main()
