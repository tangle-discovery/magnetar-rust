#!/usr/bin/env python3
"""Recheck published corrective evidence. Does not execute the native prover."""
import argparse
import base64
from collections import Counter
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tarfile
import tempfile

TARGET = "6c5daabe27353457379e5f03f3e2cee51cad00fb"
ARCHIVE_SHA256 = "4997df823abf69f70be324a5d2b2b2ec5545e51680da7badff1f421f6f59f6e6"
PREFIX = Path("pages/magnetar-rust-sandbox/work/release-referee/artifacts")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fenced_json(path):
    return json.loads(path.read_text().split("```json\n", 1)[1].rsplit("```", 1)[0])


def check(pages_root, repo):
    index = fenced_json(pages_root / PREFIX / "index.json.md")
    assert index["archive_sha256"] == ARCHIVE_SHA256
    assert len(index["packet_pages"]) == 15
    parts = [fenced_json(pages_root / p) for p in index["packet_pages"]]
    assert [p["index"] for p in parts] == list(range(15))
    assert all(p["total"] == 15 and p["archive_sha256"] == ARCHIVE_SHA256 for p in parts)
    raw = base64.b64decode("".join(p["payload"] for p in parts), validate=True)
    assert len(raw) == index["archive_bytes"] == 1337552
    assert digest(raw) == ARCHIVE_SHA256
    with tempfile.TemporaryDirectory(dir=pages_root) as tmp:
        root = Path(tmp)
        members = set()
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:xz") as archive:
            for member in archive:
                path = PurePosixPath(member.name)
                assert member.isfile() and not path.is_absolute() and ".." not in path.parts
                assert member.name in index["files"] and member.name not in members
                members.add(member.name)
                data = archive.extractfile(member).read()
                meta = index["files"][member.name]
                assert len(data) == meta["bytes"] and digest(data) == meta["sha256"], member.name
                dest = root / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
        assert members == set(index["files"]) and len(members) == 258
        evidence = root / "corrective"
        binding = json.loads((evidence / "source-binding.json").read_text())
        assert binding["target"] == TARGET
        assert len(binding["snapshot_sha256"]) == 14
        current_differences = []
        for name, expected in binding["snapshot_sha256"].items():
            assert digest((evidence / "source" / name).read_bytes()) == expected, name
            if repo is not None:
                data = subprocess.check_output(["git", "-C", str(repo), "show", TARGET + ":" + name])
                assert digest(data) == expected, name
                if digest((repo / name).read_bytes()) != expected:
                    current_differences.append(name)
        # Independently check the denied path identities, beyond the retained
        # assessor's count check. Historical paths are data, never opened here.
        forbidden = json.loads((evidence / "forbidden-programs.json").read_text())
        assert len(forbidden) == len(set(forbidden)) == 448
        jail_receipts = []
        for receipt in sorted((evidence / "native").glob("*.receipt.json")):
            data = json.loads(receipt.read_text())
            if data["landlock"]:
                err = receipt.with_name(receipt.name.replace(".receipt.json", ".stderr")).read_text()
                actual = [line.removeprefix("LANDLOCK_DENIED_PROGRAM ")
                          for line in err.splitlines() if line.startswith("LANDLOCK_DENIED_PROGRAM ")]
                assert Counter(actual) == Counter(forbidden), receipt.name
                jail_receipts.append(data)
        assert len(jail_receipts) == 21
        assert sum(p["exit_code"] == 0 for p in jail_receipts) == 4
        assert sum(p["exit_code"] > 0 for p in jail_receipts) == 17
        assessor = root / "assess_corrective.py"
        for extra, sentinel in [([], "CORRECTIVE_EVIDENCE_ASSESSED"),
                                (["--calibrate"], "CORRECTIVE_ASSESSOR_CALIBRATED_4_OF_4")]:
            result = subprocess.run([sys.executable, str(assessor), "--evidence", str(evidence)] + extra,
                                    capture_output=True, text=True)
            assert result.returncode == 0 and sentinel in result.stdout, result.stderr
            print(result.stdout, end="")
    print(json.dumps({"target": TARGET, "archive_sha256": ARCHIVE_SHA256,
                      "archived_files_verified": 258, "source_snapshots_verified": 14,
                      "git_target_checked": repo is not None,
                      "current_snapshot_differences": current_differences if repo else None,
                      "exact_denied_path_sets_verified": 21,
                      "native_commands_newly_executed": 0,
                      "overall_security": "UNKNOWN"}, indent=2))
    print("CHECKED_CORRECTIVE_RECOVERY")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pages-root", type=Path, default=Path.cwd())
    parser.add_argument("--repo", type=Path)
    args = parser.parse_args()
    try:
        check(args.pages_root.resolve(), args.repo.resolve() if args.repo else None)
    except (AssertionError, OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f"CORRECTIVE_RECOVERY_REJECTED: {exc}")
