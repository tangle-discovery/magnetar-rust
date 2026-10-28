#!/usr/bin/env python3
"""Compare known source alerts with the release's declared gap registry.

This checks disclosure only. It does not establish a cryptographic finding,
close any gap, or assess the truth of a supplied alert.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path


def read_json(path):
    raw = Path(path).read_bytes()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def registry(rows, label, claim_ids):
    if not isinstance(rows, list):
        raise ValueError(f"{label}: expected a JSON list")
    result = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError(f"{label}: gap must be an object")
        ident = row.get("id")
        if not isinstance(ident, str) or not ident.strip() or ident in result:
            raise ValueError(f"{label}: missing, empty or duplicate gap id")
        claims = row.get("claims")
        if (not isinstance(claims, list) or not claims
                or any(not isinstance(c, str) or c not in claim_ids for c in claims)
                or len(set(claims)) != len(claims)):
            raise ValueError(f"{label}: {ident}: invalid claim ids")
        evidence = row.get("evidence")
        if not isinstance(evidence, str) or not evidence.strip():
            raise ValueError(f"{label}: {ident}: missing evidence")
        result[ident] = row
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--declared", required=True)
    ap.add_argument("--alerts", required=True)
    ap.add_argument("--claims", required=True)
    args = ap.parse_args()
    try:
        declared_data, declared_hash = read_json(args.declared)
        alerts_data, alerts_hash = read_json(args.alerts)
        claim_data, claims_hash = read_json(args.claims)
        claim_rows = claim_data["claims"]
        if not isinstance(claim_rows, list) or not claim_rows:
            raise ValueError("claims: empty or invalid registry")
        claim_ids = {r["id"] for r in claim_rows}
        if len(claim_ids) != len(claim_rows) or not all(
                isinstance(c, str) and c.strip() for c in claim_ids):
            raise ValueError("claims: invalid or duplicate claim id")
        declared = registry(declared_data, "declared", claim_ids)
        alerts = registry(alerts_data, "alerts", claim_ids)
        if not alerts:
            raise ValueError("alerts: empty input cannot certify disclosure")
        missing = sorted(set(alerts) - set(declared))
        omitted = {ident: sorted(set(row["claims"]) - set(declared[ident]["claims"]))
                   for ident, row in alerts.items() if ident in declared}
        omitted = {k: v for k, v in omitted.items() if v}
        report = {
            "scope": "disclosure-only; alert truth and closure unassessed",
            "declared_sha256": declared_hash,
            "alerts_sha256": alerts_hash,
            "claims_sha256": claims_hash,
            "declared_count": len(declared), "alert_count": len(alerts),
            "missing_gap_ids": missing, "omitted_claims": omitted,
        }
        print(json.dumps(report, indent=2, sort_keys=True))
        if missing or omitted:
            print(f"KNOWN_GAP_DISCLOSURE_MISSING gaps={len(missing)} claim_rows={len(omitted)}")
            return 1
        print("KNOWN_GAP_DISCLOSURE_COVERED")
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"KNOWN_GAP_INPUT_REJECTED: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
