#!/usr/bin/env python3
"""Rerun the isolated static/codec construction on the source-bound e16 case.

Run from the repository root. No acceptance checker or parameters are edited.
The alternate proof must expand byte-for-byte before the native verifier runs.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "benches/proof-size-e-static/e16"
ENV = dict(os.environ, RUSTC_WRAPPER="", MAGNETAR_THREADS="8")


def run(argv, log):
    with (OUT / log).open("w") as f:
        p = subprocess.run(argv, cwd=ROOT, env=ENV, stdout=f, stderr=subprocess.STDOUT)
    if p.returncode:
        raise RuntimeError(f"{argv!r} exited {p.returncode}; see {OUT / log}")


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    run(["cargo", "build", "--release", "--offline", "--locked"], "build.log")
    for name in ["pcs_merkle_codec", "static_opening"]:
        run(["cargo", "test", "--release", "--offline", "--locked", "-p", "mprove", "--lib", name, "--", "--nocapture"], name + ".log")
    run(["cargo", "build", "--release", "--offline", "--locked", "-p", "mprove", "--example", "canonical_merkle"], "example-build.log")
    seed = bytes.fromhex("cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2")
    (OUT / "input.bin").write_bytes(seed)
    elf = ROOT / "guests/scale/bin/fibonacci-scale.e16.elf"
    run(["target/release/magnetar-preprocess", "--program", str(elf), "--vk", str(OUT / "vk.bin")], "preprocess.log")
    run(["target/release/magnetar-prove", "--program", str(elf), "--input", str(OUT / "input.bin"), "--cycles", "65536", "--proof", str(OUT / "proof.bin"), "--public", str(OUT / "public.json")], "prove.log")
    run(["target/release/examples/canonical_merkle", str(OUT)], "native-controls.log")
    run([sys.executable, "benches/proof-size-e-static/check.py", str(OUT)], "byte-conservation.log")
    report = json.loads((OUT / "codec-accounting.json").read_text())
    assert report["before_bytes"] == (OUT / "proof.bin").stat().st_size
    assert report["after_bytes"] == (OUT / "proof.dictionary.bin").stat().st_size
    assert report["native_controls"] == "PASS"
    files = [elf, OUT / "input.bin", OUT / "proof.bin", OUT / "proof.dictionary.bin", OUT / "joint.native.bin", OUT / "joint.dictionary.bin", OUT / "vk.bin", OUT / "public.json", Path(__file__), ROOT / "benches/proof-size-e-static/check.py",
             *(ROOT / "target/release" / n for n in ["magnetar-prove", "magnetar-preprocess", "magnetar-verify"]), ROOT / "target/release/examples/canonical_merkle"]
    identity = {"source": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                "branch": subprocess.check_output(["git", "branch", "--show-current"], cwd=ROOT, text=True).strip(),
                "crates_tree": subprocess.check_output(["git", "rev-parse", "HEAD:crates"], cwd=ROOT, text=True).strip(),
                "hostname": platform.node(), "uname": list(platform.uname()), "cpu_model": next((s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines() if s.startswith("model name")), "unknown"),
                "cpu_max": Path("/sys/fs/cgroup/cpu.max").read_text().strip(), "memory_max": Path("/sys/fs/cgroup/memory.max").read_text().strip(),
                "toolchain": subprocess.check_output(["rustc", "-Vv"], env=ENV, text=True),
                "sha256": {str(p.relative_to(ROOT)): sha(p) for p in files},
                "assumptions": {"queries": 149, "rate": 0.125, "conditional_bits_per_level": 123.68117478509545, "established_bits": 0},
                "scope": "alternate codec only; production C3 integration pending parent review"}
    (OUT / "identity.json").write_text(json.dumps(identity, indent=2) + "\n")
    print("STATIC_CODEC_E_PASS", report["before_bytes"], report["after_bytes"], "native controls PASS; integration pending")


if __name__ == "__main__":
    main()
