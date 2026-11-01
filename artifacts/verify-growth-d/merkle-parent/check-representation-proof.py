#!/usr/bin/env python3
"""Replay the fixed terminal-v4 Merkle representation proof pair.

Fresh parent calls are untimed diagnostics in a program-free directory. Child
wall/CPU/RSS measurements retain the child's hardware and timer boundaries.
"""
import argparse
import hashlib
import json
from pathlib import Path
import statistics
import subprocess

REF = "519871fe83659ba198a1dfe9ce87cd5b2d213585"
BASE = "artifacts/verify-growth-d/merkle/representation/proof-round8/"
VFY_REF = "1dc3be4180a789766c34284ded2738703703e6f7"
VFY_PATH = "artifacts/verify-growth-d/ladder/current-b8e9cef/frozen-bin/magnetar-verify"
VFY_SHA = "46e772952048b16c9f1579a0825da2bb9d3a703afc6c6860f9ef495e11a4cd1b"
CRATES_TREE = "4d9305f3add6a6067c7bc882bf409329feeb8e73"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)

    def blob(ref, path):
        return subprocess.check_output(["git", "-C", str(root), "show", ref + ":" + path])

    raw = blob(REF, BASE + "receipt.json")
    child = json.loads(raw)
    assert child["binaries"]["magnetar-verify"] == VFY_SHA
    tree = subprocess.check_output(["git", "-C", str(root), "rev-parse", child["source_commit"] + ":crates"], text=True).strip()
    assert tree == CRATES_TREE
    assert child["requested_cycles"] == 32768
    vfy = out / "magnetar-verify"
    vfy.write_bytes(blob(VFY_REF, VFY_PATH))
    assert hashlib.sha256(vfy.read_bytes()).hexdigest() == VFY_SHA
    vfy.chmod(0o700)
    report = dict(child_commit=REF, child_receipt_sha256=hashlib.sha256(raw).hexdigest(),
                  proof_source=child["source_commit"], production_crates_tree=tree,
                  verifier_sha256=VFY_SHA, protocol="terminal-v4", seed_hex=child["seed_hex"],
                  scope="Parent fresh 2 honest/8 rejection native calls in program-free cwd plus committed byte/metric checks. No new kernel read-denial, independent ISA, parent timing or universal equivalence claim. Child timings are raw local diagnostics and not a speedup claim. Full-system established bits remain zero.",
                  rows=[], calls=[])

    def save():
        (out / "receipt.json").write_text(json.dumps(report, indent=2) + "\n")

    for arm, expected_retired, elf_sha in [
        ("before", 18278, "16d9b49b5b074035fb5107a11d67bf0ea617571c8ae4ac07d57d3e912932a5ed"),
        ("after", 17376, "cd7b7040d77f13a12cc20d1698b13a114593c2dd27d807d2cb8028830e6c19b6"),
    ]:
        row = child["rows"][arm]
        assert row["elf_sha256"] == elf_sha
        trace = row["trace"]
        assert trace["retired"] == expected_retired
        assert trace["micro_rows"] == 32768
        assert trace["active_micro_rows"] == expected_retired + 11
        assert trace["active_micro_rows"] + trace["halted_rows"] == 32768
        proof = blob(REF, BASE + arm + "/proof.bin")
        vk = blob(REF, BASE + arm + "/vk.bin")
        public_raw = blob(REF, BASE + arm + "/public.json")
        public = json.loads(public_raw)
        assert len(proof) == row["proof_bytes"] == 1071520
        assert hashlib.sha256(proof).hexdigest() == row["proof_sha256"]
        assert len(vk) == row["vk_bytes"] == 155
        assert public["input"] == child["seed_hex"]
        assert public["program"] == elf_sha
        assert public["output"] == trace["output"]
        for name, data in [("proof.bin", proof), ("vk.bin", vk), ("public.json", public_raw)]:
            (out / name).write_bytes(data)
        calls = row["commands"]
        strict = [c for c in calls if "--cycles" in c["argv"] and c["argv"][c["argv"].index("--cycles") + 1] == "4096"]
        assert len(strict) == 1 and strict[0]["exit"] == 1
        assert "did not halt within requested --cycles 4096" in strict[0]["stderr"]
        trials = row["verify_trials"]
        assert row["verify_warmup"]["exit"] == 0 and len(trials) == 3
        assert all(c["exit"] == 0 and "ms ACCEPT" in c["stderr"] for c in trials)
        medians = dict(wall_s=statistics.median(c["wall_s"] for c in trials),
                       cpu_s=statistics.median(c["user_s"] + c["system_s"] for c in trials),
                       peak_rss_kib=statistics.median(c["peak_rss_kib"] for c in trials))
        assert medians["wall_s"] == row["verify_median_wall_s"]
        assert medians["cpu_s"] == row["verify_median_cpu_s"]
        assert medians["peak_rss_kib"] == row["verify_median_peak_rss_kib"]
        report["rows"].append(dict(arm=arm, trace=trace, proof_bytes=len(proof), vk_bytes=len(vk),
                                   elf_sha256=elf_sha, proof_sha256=row["proof_sha256"],
                                   vk_sha256=hashlib.sha256(vk).hexdigest(),
                                   public_sha256=hashlib.sha256(public_raw).hexdigest(),
                                   child_verify_medians=medians,
                                   child_prove={k: row["prove"][k] for k in ["wall_s", "user_s", "system_s", "peak_rss_kib"]}))
        common = ["--vk", str(out / "vk.bin"), "--cycles", "32768", "--proof", str(out / "proof.bin"), "--public", str(out / "public.json")]
        altered = bytearray(proof); altered[len(altered) // 2] ^= 1
        (out / "changed.bin").write_bytes(altered)
        bad_public = dict(public)
        output = bytearray.fromhex(public["output"]); output[0] ^= 1
        bad_public["output"] = output.hex()
        (out / "changed.json").write_text(json.dumps(bad_public))
        other = "after" if arm == "before" else "before"
        (out / "other.vk").write_bytes(blob(REF, BASE + other + "/vk.bin"))
        variants = [("honest", common, 0)]
        for label, index, value in [("modified-proof", 5, str(out / "changed.bin")),
                                     ("modified-output", 7, str(out / "changed.json")),
                                     ("different-key", 1, str(out / "other.vk")),
                                     ("different-request", 3, "65536")]:
            argv = list(common); argv[index] = value
            variants.append((label, argv, 1))
        for label, argv, wanted_exit in variants:
            result = subprocess.run([str(vfy)] + argv, cwd=out, capture_output=True, text=True)
            report["calls"].append(dict(arm=arm, label=label, argv=[str(vfy)] + argv,
                                        exit=result.returncode, stdout=result.stdout, stderr=result.stderr))
            save()
            assert result.returncode == wanted_exit
            assert ("ms ACCEPT" if wanted_exit == 0 else "magnetar-verify: REJECT") in result.stderr
    report["proof_byte_ratio"] = report["rows"][1]["proof_bytes"] / report["rows"][0]["proof_bytes"]
    save()
    for path in out.iterdir():
        if path.name != "receipt.json":
            path.unlink()
    print("PARENT_MERKLE_PROOF_CHECK_PASS honest=2 rejection=8 proofBytes1071520Both VK155 protocolTerminalV4")


if __name__ == "__main__":
    main()
