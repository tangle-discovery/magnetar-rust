#!/usr/bin/env python3
"""Independently recompute the committed strict-budget receipt assertions."""
import hashlib
import json
import subprocess


def blob(commit, path):
    return subprocess.check_output(["git", "show", f"{commit}:{path}"])


def main():
    commit = "0a4d1e125d8b13f0e3336a43eb02e0398e0e7d44"
    prefix = "artifacts/verify-growth/budget-j/"
    after = json.loads(blob(commit, prefix + "final/receipt.json"))
    before = json.loads(blob(commit, prefix + "before/receipt.json"))
    provenance = json.loads(blob(commit, prefix + "provenance.json"))
    assert len(before["cases"]) == len(after["cases"]) == 6
    assert [r["requested"] for r in after["cases"]] == [1, 3, 12, 2048, 2049, 2049]
    assertions = 0
    for row in after["cases"]:
        assert (row["prove_exit"] == 0) == (row["retired_instructions"] <= row["requested"])
        assertions += 1
        if row["prove_exit"] == 0:
            assert row["proof_retired"] == row["retired_instructions"]
            assert row["proof_retired"] <= 2 ** row["proof_log_t"]
            for verification in row["verifications"]:
                assert (verification["exit"] == 0) == (verification["requested"] == row["requested"])
                assertions += 1
        if "changed_field_and_flag_exit" in row:
            assert row["changed_field_and_flag_exit"] > 0
            assertions += 1
    assert after["cases"][2]["changed_field_and_flag_exit"] > 0
    assert before["cases"][3]["retired_instructions"] == 2049
    assert before["cases"][3]["requested"] == 2048
    assert before["cases"][3]["prove_exit"] == 0
    assert after["cases"][3]["prove_exit"] != 0
    source_checks = 0
    for path, expected in provenance["source_hashes"].items():
        assert hashlib.sha256(blob(provenance["source_commit"], path)).hexdigest() == expected, path
        source_checks += 1
    assert after["binary_hashes"] == {name: provenance["evidence_hashes"]["target/release/" + name]
                                     for name in after["binary_hashes"]}
    whitespace = subprocess.run(["git", "diff", "--check", "a72a28c", commit],
                                capture_output=True, text=True)
    expected_whitespace = (prefix + "audit-budget-tests.log:1052: new blank line at EOF.",
                           prefix + "prefix-test.log:1047: new blank line at EOF.")
    assert tuple(whitespace.stdout.strip().splitlines()) == expected_whitespace
    print(json.dumps({"scope": "committed receipt/source consistency; root owns native rerun",
                      "commit": commit, "native_truth_assertions_recomputed": assertions,
                      "source_hashes_checked": source_checks,
                      "source_review_blocker_found": False,
                      "remaining_diff_check_findings": list(expected_whitespace)}, indent=2))
    print("STRICT_BUDGET_RECEIPT_REVIEW_PASS")


if __name__ == "__main__":
    main()
