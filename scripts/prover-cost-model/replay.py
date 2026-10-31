#!/usr/bin/env python3
"""Replay saved accounting from plain files or single-fence Knowledge pages.

Usage: python3 replay.py ARTIFACTS_DIR [--scaling SCALING_JSON]
Does not assert cryptographic validity from a digest: fresh verification is the
separate CLI experiment in audit.py. Rejects incomplete/degraded receipts.
"""
import copy
import csv
import hashlib
import io
import json
import math
from pathlib import Path
import re
import struct
import sys
import tomllib


def payload(path):
    data = Path(path).read_bytes()
    if data.startswith(b"```"):
        lines = data.splitlines(keepends=True)
        assert lines[-1].strip() == b"```"
        return b"".join(lines[1:-1])
    return data


def get(base, name):
    path = base / name
    if not path.exists() and name.startswith("archived/"):
        candidate = base / name.removeprefix("archived/")
        if candidate.exists():
            path = candidate
    if not path.exists():
        path = base / (name + ".md")
    return payload(path)


def h(data):
    return hashlib.sha256(data).hexdigest()


def close(a, b):
    assert math.isfinite(a) and math.isfinite(b) and math.isclose(a, b, rel_tol=1e-9, abs_tol=1e-8)


def validate_source(base):
    audit = json.loads(get(base, "source-audit.json"))
    assert audit["dispute"]["status"] == "OPEN"
    assert {x["label"] for x in audit["profiles"]} == {"rc3", "inherited", "archive"}
    for profile in audit["profiles"]:
        data = get(base, "sources/" + profile["label"] + "/Cargo.toml")
        assert h(data) == profile["files"]["Cargo.toml"]["sha256"]
        actual = tomllib.loads(data.decode())["profile"]["release"]
        assert actual == profile["release"] and actual["opt-level"] == 3
    growths = {}
    for archive in audit["archived"]:
        folder = archive["archive"]
        for name, item in archive["raw_files"].items():
            assert h(get(base, "archived/" + folder + "/" + name)) == item["sha256"]
        summary = list(csv.DictReader(io.StringIO(get(base, "archived/" + folder + "/summary.csv").decode())))
        stages = list(csv.DictReader(io.StringIO(get(base, "archived/" + folder + "/stages.csv").decode())))
        checked = []
        for k in (12, 14, 16):
            row = next(r for r in summary if r["guest"] == "verify-scale" and int(r["point_log2_t"]) == k)
            assert row["outcome"] == "ok" and int(row["log2_t"]) == k
            assert int(row["retired"]) == 27 + 6 * int(row["seed_a"])
            assert 0 < int(row["retired"]) <= 1 << k
            log = get(base, "archived/" + folder + f"/verify-scale.{k}.log").decode()
            outer = float(re.search(r"\[c3-timing\]\s+vs:outer\s+([\d.]+) s", log)[1])
            close(outer, float(next(r["seconds"] for r in stages if r["guest"] == "verify-scale"
                        and int(r["point_log2_t"]) == k and r["stage"] == "vs:outer")))
            assert int(re.search(r"^ELAPSED_MS (\d+)$", log, re.M)[1]) == int(row["prove_ms"])
            assert re.search(r"^EXIT 0$", log, re.M)
            close(archive["rows"][(k - 12) // 2]["outer_s"], outer)
            checked.append((1 << k, outer))
        (ta, a), (tb, b) = checked[1:]
        dbl = math.log2(tb / ta)
        assert dbl == 2
        raw = b / a
        per = raw ** (1 / dbl)
        close(raw, archive["growth_14_16"]["raw_ratio"])
        close(per, archive["growth_14_16"]["per_doubling"])
        growths[folder] = per
    print("ARCHIVED_CHECKS_OK before={:.9f}/dbl after={:.9f}/dbl dispute=OPEN".format(
        growths["c3-scale-20261020"], growths["after-vsouter"]))
    rates = json.loads(get(base, "rc3-rates.json"))
    for row in rates:
        log = get(base, "rc3-rates/" + row["label"] + "/prove.log")
        assert h(log) == row["files"]["prove.log"]["sha256"]
        wall = int(re.search(rb"^WALL_MS (\d+)$", log, re.M)[1]) / 1000
        hdr = get(base, "rc3-rates/" + row["label"] + "/proof-header.hex").decode().strip()
        magic, version, k, retired = struct.unpack("<4sIII", bytes.fromhex(hdr))
        assert magic == b"MAGP" and version == row["version"] and k == row["log2_t"] == 20
        assert row["T"] == 1 << k and row["retired"] == retired
        close(row["whole_cli_wall_s"], wall)
        close(row["padded_cycles_per_s"], (1 << k) / wall)
        close(row["retired_cycles_per_s"], retired / wall)
        close(row["raw_cross_host_ratio_padded"], row["paper_table3_2p20_rate"] * wall / (1 << k))
        assert row["scope_equivalence"].startswith("NO") and row["host_equivalence"].startswith("NO")
        assert row["runtime_binary_sha256"] == "UNKNOWN"
    print("RC3_RATE_ARITHMETIC_OK scope/host mismatch retained; no normalized speedup")


def validate_scaling(info):
    assert info["build"]["exit"] == 0 and info["release_profile"]["opt-level"] == 3
    assert len(info["rows"]) == 4
    assert [r["label"] for r in info["rows"]] == ["warmup", "e14", "e15", "e16"]
    seed = bytes.fromhex(info["seed_hex"])
    assert len(seed) == 32 and h(seed) == info["input_sha256"]
    for row in info["rows"]:
        assert row["prove"]["exit"] == row["verify"]["exit"] == 0
        assert row["T"] == row["requested_cycles"] == 1 << row["log2_t"]
        assert 0 < row["retired"] <= row["T"]
        magic, version, k, retired = struct.unpack("<4sIII", bytes.fromhex(row["header_hex"]))
        assert magic == b"MAGP" and version == row["version"] and k == row["log2_t"] and retired == row["retired"]
        assert row["host"] == info["host"]["hostname"] and row["input_sha256"] == info["input_sha256"]
        assert row["public"]["input"] == seed.hex()
        for key in ("wall_s", "user_s", "system_s", "maxrss_kib"):
            assert math.isfinite(row["prove"][key]) and row["prove"][key] >= 0
        assert row["prove"]["wall_s"] > 0 and row["marks"]["outer_s"] > 0
        close(row["padded_cycles_per_s"], row["T"] / row["prove"]["wall_s"])
        close(row["retired_cycles_per_s"], row["retired"] / row["prove"]["wall_s"])
        if info.get("workload_family"):
            assert row["elf_sha256"] == info["programs"][row["label"]]["sha256"]
    if info.get("growth"):
        assert len(info["growth"]) == 2
        for a, b, g in zip(info["rows"][1:], info["rows"][2:], info["growth"]):
            assert (g["from"], g["to"]) == (a["label"], b["label"])
            close(g["whole_cli"]["raw_ratio"], b["prove"]["wall_s"] / a["prove"]["wall_s"])
            close(g["outer"]["raw_ratio"], b["marks"]["outer_s"] / a["marks"]["outer_s"])


def calibrate(info):
    mutations = [lambda x: x["rows"].pop(),
                 lambda x: x["rows"][1]["prove"].update(wall_s=float("nan")),
                 lambda x: x["rows"][1]["verify"].update(exit=1),
                 lambda x: x["rows"][1].update(T=1),
                 lambda x: x["rows"][1].update(retired=0),
                 lambda x: x["rows"][1].update(host="wrong-host"),
                 lambda x: x["rows"][1].update(header_hex="00" * 16)]
    for mutate in mutations:
        bad = copy.deepcopy(info)
        mutate(bad)
        try:
            validate_scaling(bad)
        except (AssertionError, KeyError, ValueError):
            continue
        raise AssertionError("degraded receipt accepted")
    print(f"CANARIES_REJECTED {len(mutations)}/{len(mutations)}")


def validate_logs(base, info):
    for row in info["rows"]:
        for name in ("prove", "verify"):
            data = get(base, row["label"] + "/" + name + ".log")
            assert h(data) == row[name]["log_sha256"], "raw log hash mismatch"
        log = get(base, row["label"] + "/prove.log").decode()
        outer = re.findall(r"\[c3-timing\]\s+vs:outer\s+([\d.]+) s", log)
        assert len(outer) == 1
        close(float(outer[0]), row["marks"]["outer_s"])
        public = get(base, row["label"] + "/public.json")
        assert h(public) == row["public_sha256"] and json.loads(public) == row["public"]
        hdr = get(base, row["label"] + "/proof-header.hex").decode().strip()
        assert hdr == row["header_hex"]
        close(row["prove"]["avg_cpu_parallelism"],
              (row["prove"]["user_s"] + row["prove"]["system_s"]) / row["prove"]["wall_s"])
    print("RAW_LOG_BINDING_OK separate VS clock; no nested-mark total")


def main():
    base = Path(sys.argv[1])
    validate_source(base)
    if len(sys.argv) == 4 and sys.argv[2] == "--scaling":
        info = json.loads(payload(sys.argv[3]))
        validate_scaling(info)
        validate_logs(Path(sys.argv[3]).parent, info)
        calibrate(info)
        print("SCALING_RECEIPTS_OK actual headers, host/input binding, verified exits, finite accounting")
    print("ACCOUNTING_REPLAY_OK")


if __name__ == "__main__":
    main()
