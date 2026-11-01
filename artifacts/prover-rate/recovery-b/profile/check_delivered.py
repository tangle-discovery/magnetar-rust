#!/usr/bin/env python3
"""Independently recompute delivered data, then execute the frozen verifier.

Receipts are parsed as data; their verdict strings never authorize acceptance.
No prover is invoked by this rerun. The verifier sees VK/public/proof argv only.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

SOURCE = "78ae09dd3286bb623dd6389ac119350f58335773"
PROVER = "696bef0a540a342019058203133054d95c594cc5ea74bac2323c330740338b26"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", type=Path, default=Path(__file__).resolve().parent)
    a = ap.parse_args()
    out = a.profile.resolve()
    spec = importlib.util.spec_from_file_location("independent", out / "independent-profile-calibration.py")
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    packet = json.loads((out / "e20-packet.json").read_text())
    # This independent implementation does not import account.py.
    account = checker.check(packet, SOURCE, PROVER)
    with tarfile.open(out / "frozen-native-binaries.tar.gz") as tar:
        for item in json.loads((out / "frozen.json").read_text())["binaries"]:
            name = Path(item["path"]).name
            data = tar.extractfile("bin/" + name).read()
            if len(data) != item["bytes"] or hashlib.sha256(data).hexdigest() != item["sha256"]:
                raise ValueError("frozen executable bytes mismatch: " + name)
    if packet["trace"]["records"] != 1048576 or packet["trace"]["retired_rv64i"] != 732652:
        raise ValueError("wrong bound true e20 trace")
    observations = []
    with tempfile.TemporaryDirectory(prefix="magnetar-delivered-", dir=out) as temp:
        temp = Path(temp)
        with tarfile.open(out / "frozen-native-binaries.tar.gz") as tar:
            (temp / "verify").write_bytes(tar.extractfile("bin/magnetar-verify").read())
        (temp / "verify").chmod(0o555)
        for name in ["proof.bin", "public.json", "vk.bin"]:
            shutil.copyfile(out / "e20" / name, temp / name)
        shutil.copyfile(out / "e20/verifier-files-only/wrong-vk.bin", temp / "wrong-vk.bin")
        public = json.loads((temp / "public.json").read_text())
        for field in ["input", "output"]:
            altered = dict(public)
            value = bytes.fromhex(public[field])
            altered[field] = (bytes([value[0] ^ 1]) + value[1:]).hex()
            (temp / ("bad-" + field + ".json")).write_text(json.dumps(altered))
        proof = bytearray((temp / "proof.bin").read_bytes())
        proof[len(proof) // 2] ^= 1
        (temp / "bad-proof.bin").write_bytes(proof)
        base = [str(temp / "verify"), "--vk", "vk.bin", "--cycles", "1048576",
                "--proof", "proof.bin", "--public", "public.json"]
        cases = [("honest", base)]
        for name, index, value in [("proof", 6, "bad-proof.bin"),
                                   ("public-output", 8, "bad-output.json"),
                                   ("public-input", 8, "bad-input.json"),
                                   ("key", 2, "wrong-vk.bin"),
                                   ("request", 4, "1048575")]:
            argv = list(base)
            argv[index] = value
            cases.append((name, argv))
        env = dict(os.environ)
        env.pop("MAGNETAR_TIMING", None)
        env.pop("MAGNETAR_RSS", None)
        for name, argv in cases:
            result = subprocess.run(argv, cwd=temp, env=env, capture_output=True, text=True)
            if (name == "honest") != (result.returncode == 0):
                raise ValueError("native verifier control failed: " + name)
            observations.append(dict(case=name, exit=result.returncode,
                                     stdout=result.stdout, stderr=result.stderr, argv=argv))
    print(json.dumps(dict(source=SOURCE, prover_sha256=PROVER,
        wall_s=account["wall_s"], child_cpu_s=account["child_cpu_s"],
        lifetime_peak_rss_kib=account["lifetime_peak_rss_kib"],
        stage_count=account["stage_count"], native_controls=observations,
        scope="data-accounting reproduction and current native verification controls; established whole-system security remains0"), indent=2))
    print("CURRENT_RELEASE_PROFILE_DELIVERED_PASS")


if __name__ == "__main__":
    main()
