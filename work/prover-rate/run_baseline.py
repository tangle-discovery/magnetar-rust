#!/usr/bin/env python3
"""Measure the unchanged release CLI on a bound true 2^20 Fibonacci trace."""
import hashlib
import json
import pathlib
import subprocess
import sys

root = pathlib.Path(__file__).resolve().parents[2]
out = root / "work/prover-rate/artifacts/baseline-e20"
out.mkdir(parents=True, exist_ok=True)
baseline = "a19cd9f35a8602ae5b0e06485a71b82483afcb20"
delta = subprocess.check_output(["git", "diff", baseline, "--", "Cargo.toml", "Cargo.lock", "crates"], cwd=root)
assert not delta, "baseline protocol/build source changed"
seed = out / "seed.bin"
seed.write_bytes(bytes.fromhex("cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2"))
elf = root / "guests/scale/bin/fibonacci-scale.e20.elf"
bins = root / "target/release"
runner = root / "work/prover-rate/run_command.py"
trace = json.loads(subprocess.check_output([str(root / "work/prover-rate/artifacts/trace_metadata"), str(elf), str(seed), "1048576"], cwd=root))
assert trace["padded_virtual_rows"] == 2**20
assert trace["retired_rv64i"] == 732652
(out / "trace.json").write_text(json.dumps(trace, indent=2) + "\n")


def run(label, argv, binds):
    args = [sys.executable, str(runner), "--out", str(out / (label + ".json"))]
    for f in binds:
        args += ["--bind", str(f)]
    subprocess.run(args + ["--"] + list(map(str, argv)), cwd=root, check=True)


vk, proof, public = [out / f for f in ("vk.bin", "proof.bin", "public.json")]
run("preprocess", [bins / "magnetar-preprocess", "--program", elf, "--vk", vk], [elf, bins / "magnetar-preprocess", vk])
run("prove", [bins / "magnetar-prove", "--program", elf, "--input", seed, "--cycles", "1048576", "--proof", proof, "--public", public], [elf, seed, bins / "magnetar-prove", proof, public])
header = proof.read_bytes()[:16]
actual_log = int.from_bytes(header[8:12], "little")
actual_retired = int.from_bytes(header[12:16], "little")
assert (actual_log, actual_retired) == (20, trace["retired_rv64i"]), (actual_log, actual_retired)
assert json.loads(public.read_text())["output"] == trace["output_hex"]
assert vk.stat().st_size <= 4096
run("verify", [bins / "magnetar-verify", "--vk", vk, "--cycles", "1048576", "--proof", proof, "--public", public], [bins / "magnetar-verify", vk, proof, public])
summary = {"protocol_baseline": baseline, "trace": trace,
           "source_sha": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
           "proof_bytes": proof.stat().st_size, "vk_bytes": vk.stat().st_size,
           "hashes": {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in [elf, seed, proof, public, vk, bins / "magnetar-prove"]},
           "scope": "CLI end-to-end includes preprocessing, execution/trace, proof generation, serialization and internal verification. Stage CPU profile is separate."}
(out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
print("BASELINE_E20_HONEST_COMPLETE", json.dumps(summary))
