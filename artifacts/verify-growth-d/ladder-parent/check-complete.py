#!/usr/bin/env python3
"""Parent replay of pinned ladder logs plus fresh program-free verification.

No proving or protocol changes. Child timings remain measurements of the child
machine; fresh parent verifier calls are untimed correctness diagnostics.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import statistics
import subprocess

REF = "1dc3be4180a789766c34284ded2738703703e6f7"
BASE = "artifacts/verify-growth-d/ladder/current-b8e9cef/"
SOURCE = "b8e9cefd5ce1e19292b0fddebd61926eec734092"
VERIFIER_SHA = "46e772952048b16c9f1579a0825da2bb9d3a703afc6c6860f9ef495e11a4cd1b"


def audit_logs(logs, rows):
    checked, medians = 0, []
    for row in rows:
        k = row["k"]
        groups = [("verify", row["honest"], 0)]
        groups += [(name, group, 1) for name, group in row["rejection"].items()]
        assert len(groups) == 5
        honest_times = []
        for name, group, expected_exit in groups:
            assert len(group["trials"]) == 3
            for label, measured in [(name + "-warmup", group["warmup"])] + [
                (f"{name}-trial-{i}", trial) for i, trial in enumerate(group["trials"], 1)
            ]:
                text = logs[f"e{k}/{label}.log"]
                assert "LANDLOCK_PROGRAM_READ_DENIED" in text
                assert ("ms ACCEPT" if expected_exit == 0 else "magnetar-verify: REJECT") in text
                raw = re.findall(r"NATIVE_WAIT4 wall_ns=(\d+) user_s=([0-9.]+) system_s=([0-9.]+) rss_kib=(\d+)", text)
                assert len(raw) == 1 and measured["exit"] == expected_exit
                wall, user, system, rss = raw[0]
                values = dict(wall_s=int(wall) / 1e9, user_s=float(user), system_s=float(system), rss_kib=int(rss))
                assert all(measured[key] == value for key, value in values.items())
                if expected_exit == 0 and label != name + "-warmup":
                    honest_times.append(values)
                checked += 1
        repeated = logs[f"e{k}/verify-core-warm.log"]
        assert "LANDLOCK_PROGRAM_READ_DENIED" in repeated
        assert len(re.findall(r"\[verify-warm\] run \d/4 [0-9.]+ ms ACCEPT", repeated)) == 4
        checked += 1
        medians.append(dict(
            k=k,
            wall_s=statistics.median(x["wall_s"] for x in honest_times),
            cpu_s=statistics.median(x["user_s"] + x["system_s"] for x in honest_times),
            rss_kib=statistics.median(x["rss_kib"] for x in honest_times),
        ))
    assert checked == 105
    return checked, medians


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)

    def blob(name):
        return subprocess.check_output(["git", "-C", str(root), "show", REF + ":" + BASE + name])

    logs = json.loads(blob("resume-182dbc/native-logs.json"))
    rows = [json.loads(blob(f"e{k}/receipt.json")) for k in [12, 14, 16, 18, 20]]
    log_count, medians = audit_logs(logs, rows)
    degraded = dict(logs)
    del degraded["e12/verify-trial-1.log"]
    try:
        audit_logs(degraded, rows)
    except KeyError:
        pass
    else:
        raise AssertionError("missing native log credited")

    report = dict(
        child_commit=REF, source=SOURCE, verifier_sha256=VERIFIER_SHA,
        scope="Independent parent parse of 105 committed child logs and proof hashes, plus 5 honest/20 rejection fresh untimed native verifier calls in program-free cwd. Child Landlock denial logs retained; parent calls add no new kernel-jail or timing claim. Full-system security bits remain zero.",
        native_logs=log_count, missing_log_control="REJECT", medians=medians,
        rows=[], calls=[])
    verifier = out / "magnetar-verify"
    verifier.write_bytes(blob("frozen-bin/magnetar-verify"))
    assert hashlib.sha256(verifier.read_bytes()).hexdigest() == VERIFIER_SHA
    verifier.chmod(0o700)

    def save():
        (out / "receipt.json").write_text(json.dumps(report, indent=2) + "\n")

    def call(k, label, argv, expected_exit):
        p = subprocess.run([str(verifier)] + [str(x) for x in argv], cwd=out, capture_output=True, text=True)
        report["calls"].append(dict(k=k, label=label, argv=[str(verifier)] + [str(x) for x in argv], exit=p.returncode, stdout=p.stdout, stderr=p.stderr))
        save()
        assert p.returncode == expected_exit
        assert ("ms ACCEPT" if expected_exit == 0 else "magnetar-verify: REJECT") in p.stderr

    for i, row in enumerate(rows):
        k = row["k"]
        assert row["source"] == SOURCE
        assert row["frozen_binary_hashes"]["magnetar-verify"] == VERIFIER_SHA
        trace = row["trace"]
        assert trace["T"] == 1 << k == trace["requested_cycles"]
        assert trace["active_micro_rows"] == trace["retired"]
        assert trace["T"] - trace["retired"] == trace["halted_rows"] <= 8
        paths = {}
        for filename in ["proof.bin", "vk.bin", "public.json"]:
            data = blob(f"e{k}/{filename}")
            assert hashlib.sha256(data).hexdigest() == row["hashes"][filename]
            path = out / filename
            path.write_bytes(data)
            paths[filename] = path
        assert paths["proof.bin"].stat().st_size == row["proof_bytes"]
        assert paths["vk.bin"].stat().st_size == row["vk_bytes"] <= 4096
        public = json.loads(paths["public.json"].read_text())
        assert public["input"] == row["seed_hex"] and public["output"] == trace["output"]
        assert public["program"] == row["elf_sha256"] == row["hashes"]["guest.elf"]
        common = ["--vk", paths["vk.bin"], "--cycles", 1 << k, "--proof", paths["proof.bin"], "--public", paths["public.json"]]
        call(k, "honest", common, 0)
        bad_proof = bytearray(paths["proof.bin"].read_bytes())
        bad_proof[len(bad_proof) // 2] ^= 1
        (out / "modified.bin").write_bytes(bad_proof)
        bad = list(common); bad[5] = out / "modified.bin"
        call(k, "modified-proof", bad, 1)
        bad_public = dict(public)
        output = bytearray.fromhex(bad_public["output"]); output[0] ^= 1
        bad_public["output"] = output.hex()
        (out / "modified.json").write_text(json.dumps(bad_public))
        bad = list(common); bad[7] = out / "modified.json"
        call(k, "modified-public", bad, 1)
        other_k = rows[(i + 1) % len(rows)]["k"]
        (out / "other.vk").write_bytes(blob(f"e{other_k}/vk.bin"))
        bad = list(common); bad[1] = out / "other.vk"
        call(k, "different-key", bad, 1)
        bad = list(common); bad[3] = 1 << (k + 1)
        call(k, "different-request", bad, 1)
        report["rows"].append(dict(k=k, trace=trace, proof_bytes=row["proof_bytes"], vk_bytes=row["vk_bytes"], hashes=row["hashes"]))
    report["wall_growth"] = medians[-1]["wall_s"] / medians[0]["wall_s"]
    report["cpu_growth"] = medians[-1]["cpu_s"] / medians[0]["cpu_s"]
    report["trace_growth"] = rows[-1]["trace"]["T"] / rows[0]["trace"]["T"]
    report["proof_ratios"] = [b["proof_bytes"] / a["proof_bytes"] for a, b in zip(rows, rows[1:])]
    report["target_pass"] = report["wall_growth"] <= 8 and report["trace_growth"] == 256 and all(x <= 2 for x in report["proof_ratios"])
    assert report["target_pass"]
    save()
    for path in out.iterdir():
        if path.name != "receipt.json":
            path.unlink()
    print(f'PARENT_COMPLETE_LADDER_CHECK_PASS honest=5 rejection=20 childLogs=105 missingLog=REJECT growth={report["wall_growth"]:.9f} proofRatiosUnder2 VK155')


if __name__ == "__main__":
    main()
