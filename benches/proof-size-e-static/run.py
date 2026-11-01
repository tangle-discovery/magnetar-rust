#!/usr/bin/env python3
"""Rerun the isolated static/codec construction on the source-bound e16 case.

Run from the repository root. No acceptance checker or parameters are edited.
The alternate proof must expand byte-for-byte before the native verifier runs.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "benches/proof-size-e-static/e16"
ENV = dict(os.environ, RUSTC_WRAPPER="", MAGNETAR_THREADS="8",
           GUEST_ELF=str(ROOT / "guests/fibonacci.elf"),
           GUEST_ELF2=str(ROOT / "guests/stream-copy.elf"))


def run(argv, log):
    with (OUT / log).open("w") as f:
        p = subprocess.run(argv, cwd=ROOT, env=ENV, stdout=f, stderr=subprocess.STDOUT)
    if p.returncode:
        raise RuntimeError(f"{argv!r} exited {p.returncode}; see {OUT / log}")


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    global OUT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay-e20", action="store_true", help="recheck the preserved lead e20 native files; does not claim a new prove")
    args = parser.parse_args()
    if args.replay_e20:
        OUT = ROOT / "benches/proof-size-e-static/e20"
    OUT.mkdir(parents=True, exist_ok=True)
    if not args.replay_e20:
        run(["cargo", "build", "--release", "--offline", "--locked"], "build.log")
        for name in ["pcs_merkle_codec", "static_opening"]:
            run(["cargo", "test", "--release", "--offline", "--locked", "-p", "mprove", "--lib", name, "--", "--nocapture"], name + ".log")
        run(["cargo", "build", "--release", "--offline", "--locked", "-p", "mprove", "--example", "canonical_merkle"], "example-build.log")
    seed = bytes.fromhex("cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2")
    (OUT / "input.bin").write_bytes(seed)
    cycles = 1048576 if args.replay_e20 else 65536
    elf = ROOT / f"guests/scale/bin/fibonacci-scale.e{20 if args.replay_e20 else 16}.elf"
    if args.replay_e20:
        # Pin the complete independently generated native files before treating
        # them as input. This is inheritance, never a fresh prove on this host.
        for name, digest in {
            "proof.bin": "ba94ca4970c6be51c09e464e094de5a9e6ed43314ead8a0dec0fd7ce57bb159d",
            "vk.bin": "6b6f1c9d35f310604726bd3883e63030120a4a9a9be8729e51933f8ebeb414e6",
            "public.json": "58eeb85a10c693f99c5a9c55769990d7e357b6f2f2170f12cffe6e00e1b2f0a2",
        }.items():
            assert sha(OUT / name) == digest, name
    else:
        run(["target/release/magnetar-preprocess", "--program", str(elf), "--vk", str(OUT / "vk.bin")], "preprocess.log")
        run(["target/release/magnetar-prove", "--program", str(elf), "--input", str(OUT / "input.bin"), "--cycles", str(cycles), "--proof", str(OUT / "proof.bin"), "--public", str(OUT / "public.json")], "prove.log")
    run(["target/release/examples/canonical_merkle", str(OUT)], "native-controls.log")
    run([sys.executable, "benches/proof-size-e-static/check.py", str(OUT)], "byte-conservation.log")
    # The standalone native CLI sees only key/proof/public files in this cwd.
    bad = bytearray((OUT / "proof.bin").read_bytes()); bad[len(bad)//2] ^= 1
    (OUT / "modified-proof.bin").write_bytes(bad)
    bad = bytearray((OUT / "vk.bin").read_bytes()); bad[43] ^= 1
    (OUT / "modified-key.bin").write_bytes(bad)
    public = json.loads((OUT / "public.json").read_text())
    raw_output = bytearray.fromhex(public["output"]); raw_output[0] ^= 1
    public["output"] = raw_output.hex()
    (OUT / "modified-public.json").write_text(json.dumps(public) + "\n")
    controls = []
    for name, key, proof, public_file, cycles, expected in [
        ("honest", "vk.bin", "proof.bin", "public.json", cycles, 0),
        ("modified-proof", "vk.bin", "modified-proof.bin", "public.json", cycles, 1),
        ("modified-output", "vk.bin", "proof.bin", "modified-public.json", cycles, 1),
        ("modified-key", "modified-key.bin", "proof.bin", "public.json", cycles, 1),
        ("modified-request", "vk.bin", "proof.bin", "public.json", cycles+1, 1)]:
        argv = [str(ROOT / "target/release/magnetar-verify"), "--vk", key, "--proof", proof, "--public", public_file, "--cycles", str(cycles)]
        p = subprocess.run(argv, cwd=OUT, env=ENV, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (OUT / (name + ".log")).write_text(p.stdout)
        controls.append(dict(name=name, argv=argv, exit_code=p.returncode))
        if p.returncode != expected:
            raise AssertionError(f"native {name}: exit{p.returncode}, expected{expected}")
    (OUT / "cli-controls.json").write_text(json.dumps(controls, indent=2) + "\n")
    if not args.replay_e20:
        run(["bash", "scripts/selfcheck.sh"], "selfcheck.log")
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
                "native_proof_source": "c69deb14923aca9939ab40dc8ee7c7ee179f5029" if args.replay_e20 else "fresh current source",
                "scope": "alternate codec only; production C3 integration pending parent review; " + ("inherited e20 native input" if args.replay_e20 else "fresh e16 native input")}
    (OUT / "identity.json").write_text(json.dumps(identity, indent=2) + "\n")
    print("STATIC_CODEC_E_PASS", report["before_bytes"], report["after_bytes"], "native controls PASS; integration pending")


if __name__ == "__main__":
    main()
