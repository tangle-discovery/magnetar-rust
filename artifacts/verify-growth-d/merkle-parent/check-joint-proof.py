#!/usr/bin/env python3
"""Parent replay of the pinned terminal-v5 Merkle count/byte tradeoff.

Pass a verifier built from the pinned source and its build receipt. These fresh
calls measure correctness only; child timing and read-denial scopes stay separate.
"""
import argparse
import hashlib
import json
from pathlib import Path
import statistics
import subprocess

REF = "387f3906c5a89391044d43e641ed2d7e99819f94"
BASE = "artifacts/verify-growth-d/merkle/joint-round/"
SOURCE = "b8dc4a934c62acc9bc0d963743b202cfc35027ef"
TREE = "84fd04587be3cdffd1c8ca884e6eb4bf879865ba"
CHILD_VERIFIER = "1f078dca00e6445b567244418ea7fa924ece91cff716a84ffbc92fa7c954a695"
DOMAIN = "magnetar-m3-c3-requested-cycles-tape-f256-totalpcs-terminal-v5"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--verifier", type=Path, required=True)
    ap.add_argument("--build-receipt", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    root = Path(__file__).resolve().parents[3]
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)

    def blob(ref, path):
        return subprocess.check_output(["git", "-C", str(root), "show", ref + ":" + path])

    def tree(ref):
        return subprocess.check_output(["git", "-C", str(root), "rev-parse", ref + ":crates"], text=True).strip()

    build = json.loads(args.build_receipt.read_text())
    assert build["source"] == SOURCE and build["production_crates_tree"] == tree(SOURCE) == TREE
    assert build["exit"] == 0
    assert DOMAIN in blob(SOURCE, "crates/mprove/src/c3.rs").decode()
    binary = args.verifier.resolve()
    parent_sha = hashlib.sha256(binary.read_bytes()).hexdigest()
    assert parent_sha == build["verifier_sha256"]
    report = dict(child_commit=REF, native_source=SOURCE, production_crates_tree=TREE,
                  protocol_domain=DOMAIN, child_verifier_sha256=CHILD_VERIFIER,
                  parent_verifier_sha256=parent_sha, parent_compiler=build["compiler"],
                  scope="Parent fresh 4 honest/16 rejection calls in a program-free cwd with a source-pinned independent compiler build; matched committed bytes and raw medians checked. No new parent timing, independent ISA or kernel read-denial claim. Raw child timing is concurrent diagnostic data. Full-system established bits remain zero.",
                  rows=[], calls=[])

    def save():
        (out / "receipt.json").write_text(json.dumps(report, indent=2) + "\n")

    for case, after_retired, after_sha, after_bytes, after_rom in [
        ("fold-proofs", 16690, "214a2c574f9910832b6756192f5fcae9593cc2316d00324bcd93df2b36860b50", 1156908, 14),
        ("table-proofs", 16722, "5a18d364da8c0fbded0c8221757f8f0d25aacaaeed808d49693279e532c0cde7", 1140008, 13),
    ]:
        raw = blob(REF, BASE + case + "/receipt.json")
        child = json.loads(raw)
        assert tree(child["source_commit"]) == TREE
        assert child["binaries"]["magnetar-verify"] == CHILD_VERIFIER
        assert child["requested_cycles"] == 32768
        for arm, retired, elf_sha, proof_bytes, rom in [
            ("before", 16770, "f21018a078155ef2403f462c0564ea2a1d052f3ec9efbe62b669f2db0ac8e40b", 1140008, 13),
            ("after", after_retired, after_sha, after_bytes, after_rom),
        ]:
            row = child["rows"][arm]
            trace = row["trace"]
            assert row["elf_sha256"] == elf_sha
            assert trace["retired"] == retired and trace["micro_rows"] == 32768
            assert trace["active_micro_rows"] == retired + 6
            assert trace["active_micro_rows"] + trace["halted_rows"] == 32768
            assert trace["a_rom"] == rom
            paths = {}
            hashes = {}
            for name in ["proof.bin", "vk.bin", "public.json"]:
                data = blob(REF, BASE + case + "/" + arm + "/" + name)
                target = out / name
                target.write_bytes(data)
                paths[name] = target
                hashes[name] = hashlib.sha256(data).hexdigest()
            assert paths["proof.bin"].stat().st_size == proof_bytes == row["proof_bytes"]
            assert hashes["proof.bin"] == row["proof_sha256"]
            assert paths["vk.bin"].stat().st_size == row["vk_bytes"] == 155
            public = json.loads(paths["public.json"].read_text())
            assert public["input"] == child["seed_hex"] and public["program"] == elf_sha
            assert public["output"] == trace["output"]
            trials = row["verify_trials"]
            assert len(trials) == 3 and row["verify_warmup"]["exit"] == 0
            assert all(c["exit"] == 0 and "ms ACCEPT" in c["stderr"] for c in trials)
            medians = dict(wall_s=statistics.median(c["wall_s"] for c in trials),
                           cpu_s=statistics.median(c["user_s"] + c["system_s"] for c in trials),
                           peak_rss_kib=statistics.median(c["peak_rss_kib"] for c in trials))
            assert medians["wall_s"] == row["verify_median_wall_s"]
            assert medians["cpu_s"] == row["verify_median_cpu_s"]
            assert medians["peak_rss_kib"] == row["verify_median_peak_rss_kib"]
            strict = [c for c in row["commands"] if "--cycles" in c["argv"] and c["argv"][c["argv"].index("--cycles") + 1] == "4096"]
            assert len(strict) == 1 and strict[0]["exit"] != 0
            assert "did not halt within requested --cycles 4096" in strict[0]["stderr"]
            report["rows"].append(dict(case=case, arm=arm, proof_source=child["source_commit"],
                                       child_receipt_sha256=hashlib.sha256(raw).hexdigest(),
                                       trace=trace, proof_bytes=proof_bytes, vk_bytes=155,
                                       hashes=hashes, child_verify_medians=medians,
                                       child_prove={k: row["prove"][k] for k in ["wall_s", "user_s", "system_s", "peak_rss_kib"]}))
            proof = bytearray(paths["proof.bin"].read_bytes()); proof[len(proof) // 2] ^= 1
            (out / "changed.bin").write_bytes(proof)
            bad_public = dict(public)
            output = bytearray.fromhex(public["output"]); output[0] ^= 1
            bad_public["output"] = output.hex()
            (out / "changed.json").write_text(json.dumps(bad_public))
            other = "after" if arm == "before" else "before"
            (out / "other.vk").write_bytes(blob(REF, BASE + case + "/" + other + "/vk.bin"))
            common = ["--vk", str(paths["vk.bin"]), "--cycles", "32768", "--proof", str(paths["proof.bin"]), "--public", str(paths["public.json"])]
            variants = [("honest", common, 0)]
            for label, index, value in [("modified-proof", 5, str(out / "changed.bin")),
                                         ("modified-output", 7, str(out / "changed.json")),
                                         ("different-key", 1, str(out / "other.vk")),
                                         ("different-request-same-trace-bucket", 3, "32767")]:
                argv = list(common); argv[index] = value
                variants.append((label, argv, 1))
            for label, argv, wanted_exit in variants:
                p = subprocess.run([str(binary)] + argv, cwd=out, capture_output=True, text=True)
                report["calls"].append(dict(case=case, arm=arm, label=label, argv=[str(binary)] + argv,
                                            exit=p.returncode, stdout=p.stdout, stderr=p.stderr))
                save()
                assert p.returncode == wanted_exit
                assert ("ms ACCEPT" if wanted_exit == 0 else "magnetar-verify: REJECT") in p.stderr
    save()
    for path in out.iterdir():
        if path.name != "receipt.json":
            path.unlink()
    print("PARENT_MERKLE_JOINT_PROOF_CHECK_PASS honest=4 rejection=16 VK155 terminalV5 sameTraceBucketRequestReject")


if __name__ == "__main__":
    main()
