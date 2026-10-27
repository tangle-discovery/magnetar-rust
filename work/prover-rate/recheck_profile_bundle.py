#!/usr/bin/env python3
"""Independently check the profile leaf's native baseline bundle and output.

This rechecks artifacts and runs a Python RV64I reference. It does not rerun
the prover, certify soundness, or turn boundary estimates into call-site data.
"""
import argparse
import base64
import hashlib
import importlib.util
import io
import json
import math
import pathlib
import re
import struct
import tarfile
import time

EXPECTED_ARCHIVE = "29c5eb7a827109d0f8e7e063b8c1b62a13893551ca3860db866f3f64cbe75aa1"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(body):
    return hashlib.sha256(body).hexdigest()


def finite(value):
    return isinstance(value, (int, float)) and math.isfinite(value) and value >= 0


def load_bundle(directory):
    index = json.loads((directory / "index.json").read_text())
    chunks = []
    for c in index["chunks"]:
        body = (directory / c["file"]).read_bytes().strip()
        require(len(body) == c["bytes"] and sha(body) == c["sha256"], "chunk hash/length")
        chunks.append(body)
    archive = base64.b64decode(b"".join(chunks), validate=True)
    require(len(archive) == index["archive_bytes"] and sha(archive) == index["archive_sha256"], "archive hash/length")
    require(sha(archive) == EXPECTED_ARCHIVE, "not the registered baseline archive")
    files = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        for member in tar.getmembers():
            p = pathlib.PurePosixPath(member.name)
            require(member.isfile() and not p.is_absolute() and ".." not in p.parts, "unsafe archive entry")
            require(member.name not in files, "duplicate archive entry")
            files[member.name] = tar.extractfile(member).read()
    for name, digest in index["manifest"]["files"].items():
        require(name in files and sha(files[name]) == digest, "manifest hash: " + name)
    return files, index


def receipt(files):
    def obj(name):
        return json.loads(files["baseline/" + name])
    total, start, trace = obj("profile/result.json"), obj("profile/start.json"), obj("trace.json")
    samples = [json.loads(s) for s in files["baseline/profile/samples.jsonl"].splitlines()]
    events = [json.loads(s) for s in files["baseline/profile/events.jsonl"].splitlines()]
    require(total["returncode"] == 0, "incomplete/failed process")
    for k in ["wall_s", "cpu_s", "user_cpu_s", "system_cpu_s", "process_maxrss_kib", "sampled_maxrss_kib"]:
        require(finite(total[k]), "invalid total " + k)
    require(abs((total["end_monotonic_ns"] - total["start_monotonic_ns"]) / 1e9 - total["wall_s"]) < 1e-9, "wall clock mismatch")
    require(abs(total["cpu_s"] - total["user_cpu_s"] - total["system_cpu_s"]) < 1e-8, "CPU mismatch")
    require(len(samples) == total["samples"], "sample count mismatch")
    require(all(a["monotonic_ns"] <= b["monotonic_ns"] for a, b in zip(samples, samples[1:])), "unordered samples")
    for s in samples:
        for k in ["cpu_s", "rss_kib", "cumulative_hwm_kib"]:
            if k in s:
                require(finite(s[k]), "nonfinite sample " + k)
    sampled_peak = max(s["rss_kib"] for s in samples if "rss_kib" in s)
    require(sampled_peak == total["sampled_maxrss_kib"], "sampled peak mismatch")
    labels = {}
    for e in events:
        match = re.search(r"\[c3-timing\]\s+(\S+)", e["line"])
        if match:
            labels.setdefault(match[1], []).append(e)
    order = ["guest_exec", "build_vs", "prove_vs", "twist_regs", "twist_ram", "tape", "scan", "state", "shift", "store", "shout", "assemble", "pcs", "rom_open", "ram0_open", "serialize", "v_parse", "v_verify_vs", "v_twist_regs", "v_twist_ram", "v_tape", "v_scan", "v_state", "v_shift", "v_store", "v_shout", "v_assemble", "v_pcs_decode", "v_pcs", "v_rom_open", "v_ram0_open"]
    require(all(len(labels.get(label, [])) == 1 for label in order), "missing/duplicate required stage")
    boundaries = [labels[label][0] for label in order]
    require(all(a["arrival_monotonic_ns"] <= b["arrival_monotonic_ns"] for a, b in zip(boundaries, boundaries[1:])), "unordered stage boundaries")
    rows = []
    for name, before, after in zip(order[1:16], boundaries, boundaries[1:16]):
        left, right = before["arrival_monotonic_ns"], after["arrival_monotonic_ns"]
        a, b = before["observation"], after["observation"]
        wall, cpu = (right - left) / 1e9, b["cpu_s"] - a["cpu_s"]
        require(finite(cpu) and finite(wall), "invalid stage duration")
        rss = [s["rss_kib"] for s in samples if left <= s["monotonic_ns"] <= right and "rss_kib" in s]
        rss.extend([a["rss_kib"], b["rss_kib"]])
        rows.append({"stage": name, "wall_s": wall, "cpu_estimate_s": cpu,
                     "cpu_per_wall": cpu / wall, "sampled_local_peak_kib": max(rss),
                     "cumulative_hwm_end_kib": b["cumulative_hwm_kib"]})
    captured_wall = (boundaries[-1]["arrival_monotonic_ns"] - boundaries[0]["arrival_monotonic_ns"]) / 1e9
    captured_cpu = boundaries[-1]["observation"]["cpu_s"] - boundaries[0]["observation"]["cpu_s"]
    require(captured_wall <= total["wall_s"] and captured_cpu <= total["cpu_s"], "boundaries outside totals")
    proof = files["baseline/proof.bin"]
    require(proof[:4] == b"MAGP" and len(proof) >= 16, "proof header")
    version, log_t, retired = struct.unpack_from("<III", proof, 4)
    require(version == 1 and 1 << log_t == trace["padded"] and retired == trace["retired"], "proof trace mismatch")
    require(trace["padded"] == 1 << 20 and trace["retired"] <= trace["requested_cycles"], "not bound e20")
    public, seed = obj("public.json"), files["baseline/assets/seed.bin"]
    require(len(seed) == 32 and public["input"] == seed.hex() and public["output"] == trace["output"], "public/seed mismatch")
    for option, name in [("--proof", "proof.bin"), ("--public", "public.json")]:
        native = total["outputs"][option]
        require(native["bytes"] == len(files["baseline/" + name]) and native["sha256"] == sha(files["baseline/" + name]), "native output hash mismatch")
    return {"status": "ARTIFACT_RECHECK_PASS", "prover_rerun": False,
            "source": start["source_commit"], "binary_sha256": start["binary_sha256"],
            "elf_sha256": sha(files["baseline/assets/fibonacci-scale.e20.elf"]), "seed_sha256": sha(seed),
            "proof_sha256": sha(proof), "proof_bytes": len(proof), "trace": trace,
            "wall_s": total["wall_s"], "cpu_s": total["cpu_s"],
            "padded_rows_per_s": trace["padded"] / total["wall_s"],
            "retired_instructions_per_s": trace["retired"] / total["wall_s"],
            "raw_paper_e20_fib_ratio": 7.54e6 * total["wall_s"] / trace["padded"],
            "raw_7_2M_floor_ratio": 7.2e6 * total["wall_s"] / trace["padded"],
            "ratios_are_hardware_normalized": False,
            "process_peak_kib": total["process_maxrss_kib"], "sampled_peak_kib": sampled_peak,
            "rss_methods_difference_kib": sampled_peak - total["process_maxrss_kib"],
            "top_stage_intervals": rows,
            "reconciliation": {"captured_wall_s": captured_wall, "captured_cpu_estimate_s": captured_cpu,
                               "unmarked_wall_s": total["wall_s"] - captured_wall,
                               "unmarked_cpu_estimate_s": total["cpu_s"] - captured_cpu},
            "limitations": ["external stderr-arrival stage boundaries; CPU quantized to 10ms and observer latency unbounded",
                            "sampled stage-local RSS is a lower bound; VmHWM is cumulative",
                            "artifact recheck is not independent native remeasurement or a soundness certificate"]}


def reference(files, repo):
    path = repo / "scripts/referee/rvref.py"
    spec = importlib.util.spec_from_file_location("profile_rvref", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    elf = files["baseline/assets/fibonacci-scale.e20.elf"]
    require(elf[:6] == b"\x7fELF\x02\x01", "ELF64LE required")
    entry, phoff = struct.unpack_from("<QQ", elf, 24)
    phsize, phnum = struct.unpack_from("<HH", elf, 54)
    segments = []
    for i in range(phnum):
        typ, flags, off, va, _pa, size, memsize, _align = struct.unpack_from("<IIQQQQQQ", elf, phoff + i * phsize)
        if typ == 1:
            segments.append((va, flags, elf[off:off + size], memsize))
    vm = module.VM(segments, entry, 1 << 20)
    began = time.monotonic()
    result = vm.run(files["baseline/assets/seed.bin"])
    trace = json.loads(files["baseline/trace.json"])
    require(result.hex() == trace["output"] and vm.cycles == trace["retired"], "independent reference mismatch")
    return {"status": "PYTHON_REFERENCE_AGREES", "interpreter_sha256": sha(path.read_bytes()),
            "retired": vm.cycles, "output": result.hex(), "reference_wall_s": time.monotonic() - began,
            "official_spike_or_qemu_claim_settled": False}


def canaries(files):
    tests = {}
    def run(name, changed):
        try:
            receipt(changed)
        except (ValueError, KeyError) as exc:
            tests[name] = str(exc)
        else:
            raise ValueError("canary incorrectly accepted: " + name)
    key = "baseline/profile/result.json"
    value = json.loads(files[key]); value["cpu_s"] = float("nan")
    run("nonfinite_cpu", {**files, key: json.dumps(value).encode()})
    value = json.loads(files[key]); value["returncode"] = -9
    run("incomplete_process", {**files, key: json.dumps(value).encode()})
    events = files["baseline/profile/events.jsonl"].splitlines()
    events = [s for s in events if not re.search(rb'\[c3-timing\]\s+pcs\s', s)]
    run("missing_pcs_stage", {**files, "baseline/profile/events.jsonl": b"\n".join(events)})
    run("truncated_proof", {**files, "baseline/proof.bin": b"MAGP"})
    value = json.loads(files["baseline/trace.json"]); value["padded"] = 1 << 19
    run("false_trace_length", {**files, "baseline/trace.json": json.dumps(value).encode()})
    return tests


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=pathlib.Path, required=True)
    parser.add_argument("--repo", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[2])
    parser.add_argument("--out", type=pathlib.Path, required=True)
    args = parser.parse_args()
    files, index = load_bundle(args.bundle)
    report = receipt(files)
    report["archive_sha256"] = index["archive_sha256"]
    report["manifest_files_checked"] = len(index["manifest"]["files"])
    report["canaries_rejected"] = canaries(files)
    report["independent_reference"] = reference(files, args.repo)
    args.out.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
    print("ARTIFACT_RECHECK_PASS", report["manifest_files_checked"], "files;", len(report["canaries_rejected"]), "canaries rejected; Python reference agrees")


if __name__ == "__main__":
    main()
