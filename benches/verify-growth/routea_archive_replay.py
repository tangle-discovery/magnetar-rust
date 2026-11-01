#!/usr/bin/env python3
"""Replay archived RouteA native proofs with a separately built verifier.

The archive holds metadata.json and six single-fenced base64 Knowledge pages.
This verifies actual bytes and binding controls; it does not measure scaling,
rerun the prover, or establish complete proof-system soundness.
"""
import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import time


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--archive", type=Path, required=True)
    ap.add_argument("--repo", type=Path, required=True)
    ap.add_argument("--bins", type=Path, required=True)
    ap.add_argument("--barrier-source", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    archive, repo, bins, barrier_source, out = [
        p.resolve() for p in (args.archive, args.repo, args.bins,
                              args.barrier_source, args.out)]
    out.mkdir(parents=True, exist_ok=False)
    meta = json.loads((archive / "metadata.json").read_text())
    report = {"scope": __doc__, "commands": [], "rows": [],
              "host": {"hostname": platform.node(),
                       "cpu_model": next(line.split(":", 1)[1].strip()
                           for line in Path("/proc/cpuinfo").read_text().splitlines()
                           if line.startswith("model name")),
                       "cpu_max": Path("/sys/fs/cgroup/cpu.max").read_text().strip(),
                       "memory_max": Path("/sys/fs/cgroup/memory.max").read_text().strip()},
              "metadata_sha256": digest((archive / "metadata.json").read_bytes()),
              "archive_page_hashes": {},
              "benchmark_sha256": digest(Path(__file__).read_bytes()),
              "barrier_source_sha256": digest(barrier_source.read_bytes()),
              "binary_hashes": {name: digest((bins / name).read_bytes())
                                for name in ["magnetar-verify", "magnetar-preprocess"]}}

    def run(argv, cwd, expected, marker=None, label=None):
        # Another worktree must not rebuild the selected target during replay.
        # Check both sides of every command, including calls through the barrier.
        for name, original in report["binary_hashes"].items():
            require(digest((bins / name).read_bytes()) == original,
                    "native binary changed before replay command: " + name)
        argv = [str(x) for x in argv]
        start = time.monotonic()
        p = subprocess.run(argv, cwd=cwd, text=True, capture_output=True,
                           timeout=120, env={**os.environ, "RAYON_NUM_THREADS": "8"})
        rec = {"label": label, "argv": argv, "cwd": str(cwd),
               "exit": p.returncode, "stdout": p.stdout, "stderr": p.stderr,
               "wall_seconds_diagnostic_only": time.monotonic() - start}
        report["commands"].append(rec)
        (out / "receipt.json").write_text(json.dumps(report, indent=2) + "\n")
        for name, original in report["binary_hashes"].items():
            require(digest((bins / name).read_bytes()) == original,
                    "native binary changed during replay command: " + name)
        require(p.returncode == expected if isinstance(expected, int)
                else p.returncode in expected, "unexpected exit: " + str(rec))
        if marker:
            require(marker in p.stdout + p.stderr, "missing marker: " + str(rec))
        return rec

    def git(*argv):
        return run(["git", "-C", repo, *argv], repo, 0)["stdout"].strip()

    report["source_commit"] = git("rev-parse", "HEAD")
    report["crates_tree"] = git("rev-parse", "HEAD:crates")
    require(report["source_commit"] == meta["cohort"]["source_commit"],
            "archive/source mismatch")
    require(report["crates_tree"] == meta["cohort"]["production_crates_tree"],
            "archive/crates mismatch")
    require(not git("diff", "--name-only", "HEAD", "--", "crates", "Cargo.lock",
                    "Cargo.toml", "vendor"), "production source modified")
    barrier = out / "readbarrier"
    run(["cc", "-O2", "-Wall", "-Wextra", barrier_source, "-o", barrier], repo, 0)
    report["barrier_binary_sha256"] = digest(barrier.read_bytes())
    guests = out / "guests"
    guests.mkdir()

    for row in meta["rows"]:
        e = row["exponent"]
        directory = out / ("e" + str(e))
        directory.mkdir()
        program = guests / ("e" + str(e) + ".elf")
        program.write_bytes(base64.b64decode(meta["final_elfs"][str(e)]["base64"],
                                            validate=True))
        require(digest(program.read_bytes()) == row["guest_sha256"], "ELF hash mismatch")
        if e == 12:
            names = ["e12-proof.bin.b64.md"]
        elif e == 20:
            names = ["e20-proof.bin.gz.part" + str(i) + ".b64.md" for i in range(2)]
        else:
            names = ["e" + str(e) + "-proof.bin.gz.b64.md"]
        encoded = []
        for name in names:
            data = (archive / name).read_bytes()
            report["archive_page_hashes"][name] = digest(data)
            text = data.decode()
            require(text.count("```base64\n") == 1, "invalid archive fence")
            encoded.append(text.split("```base64\n", 1)[1].rsplit("\n```", 1)[0].strip())
        proof = base64.b64decode("".join(encoded), validate=True)
        if e != 12:
            proof = gzip.decompress(proof)
        require(len(proof) == row["proof_bytes"] and digest(proof) == row["proof_sha256"],
                "proof bytes differ")
        (directory / "proof.bin").write_bytes(proof)
        public_text = meta["public_files"][str(e)]
        require(digest(public_text.encode()) == row["public_sha256"], "public hash differs")
        (directory / "public.json").write_text(public_text)
        public = json.loads(public_text)
        require(digest(bytes.fromhex(public["input"])) == row["input_sha256"],
                "input hash differs")
        run([bins / "magnetar-preprocess", "--program", program,
             "--vk", directory / "vk.bin"], repo, 0, label="preprocess-e" + str(e))
        vk = (directory / "vk.bin").read_bytes()
        require(len(vk) == row["vk_bytes"] and digest(vk) == row["vk_sha256"],
                "fresh key differs")
        report["rows"].append({"exponent": e, "requested": row["requested"],
                               "recorded_retired": row["retired"],
                               "proof_bytes": len(proof), "proof_sha256": digest(proof),
                               "vk_bytes": len(vk), "vk_sha256": digest(vk),
                               "elf_sha256": digest(program.read_bytes()),
                               "input_sha256": row["input_sha256"],
                               "controls": []})

    for i, row in enumerate(meta["rows"]):
        e, cycles = row["exponent"], row["requested"]
        directory = out / ("e" + str(e))
        program = guests / ("e" + str(e) + ".elf")
        verifier = bins / "magnetar-verify"

        def verify(label, proof="proof.bin", public="public.json", vk="vk.bin",
                   requested=cycles, honest=False, deny=program):
            rec = run([barrier, deny, verifier, "--vk", vk, "--cycles", requested,
                       "--proof", proof, "--public", public],
                      directory, 0 if honest else 1,
                      "ACCEPT" if honest else "REJECT", label="e" + str(e) + "-" + label)
            require("PROGRAM_READ_DENIED" in rec["stderr"], "program-read barrier absent")
            report["rows"][i]["controls"].append({"label": label, "exit": rec["exit"]})

        argv = [barrier, directory / "vk.bin", verifier, "--vk", "vk.bin",
                "--cycles", cycles, "--proof", "proof.bin", "--public", "public.json"]
        run(argv, directory, 125, "guest readable inside barrier",
            label="e" + str(e) + "-barrier-calibration")
        verify("honest", honest=True)
        proof = (directory / "proof.bin").read_bytes()
        for offset in [0, len(proof) // 2, len(proof) - 1]:
            changed = bytearray(proof)
            changed[offset] ^= 1
            (directory / "bad-proof.bin").write_bytes(changed)
            verify("proof-" + str(offset), proof="bad-proof.bin")
        public = json.loads((directory / "public.json").read_text())
        for field in ["input", "output"]:
            changed = dict(public)
            changed[field] = ("01" if changed[field][:2] == "00" else "00") + changed[field][2:]
            (directory / "bad-public.json").write_text(json.dumps(changed))
            verify(field, public="bad-public.json")
        verify("request", requested=cycles + 1)
        other = meta["rows"][(i + 1) % len(meta["rows"])]
        other_dir = out / ("e" + str(other["exponent"]))
        (directory / "other.vk").write_bytes((other_dir / "vk.bin").read_bytes())
        verify("cross-key", vk="other.vk")
        changed = {**public, "program": other["guest_sha256"]}
        (directory / "other-public.json").write_text(json.dumps(changed))
        verify("cross-key-matching-public", vk="other.vk", public="other-public.json")
    report["status"] = "NATIVE_ARCHIVE_REPLAY_PASS"
    report["timing_claim"] = False
    report["soundness_certificate"] = False
    (out / "receipt.json").write_text(json.dumps(report, indent=2) + "\n")
    print("NATIVE_ARCHIVE_REPLAY_PASS rungs=" + str(len(report["rows"])) +
          " honest=5 bad=40 barrier_calibrations=5")


if __name__ == "__main__":
    main()
