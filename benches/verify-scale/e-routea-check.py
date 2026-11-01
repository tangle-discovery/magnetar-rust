#!/usr/bin/env python3
"""Check the recorded native cohort, deriving metrics from raw observations.

This is a consistency audit of recorded evidence. Re-running the native proof
system requires e-routea.py and e-routea-remeasure.py on the committed source.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import statistics

DEFAULT = "pages/magnetar-rust-sandbox/work/verify-growth/artifacts/e-routea-cohort.json.md"

def check(path):
    source=Path(path).read_text()
    data=json.loads(source.split("```json\n",1)[1].rsplit("```",1)[0])
    rows=data["rows"]; meta=data["cohort"]; matched=data["matched_verification"]
    assert [r["exponent"] for r in rows]==[12,14,16,18,20]
    assert meta["source_commit"]==matched["source_commit"]
    assert meta["uname"]==matched["uname"] and meta["cpu_max"]==matched["cpu_max"]
    seed=bytes.fromhex("cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2")
    seed_hash=hashlib.sha256(seed).hexdigest()
    raw=data["raw"]
    for row,m in zip(rows,matched["rows"]):
        e=row["exponent"]; n=2**e; prefix=f"e{e}/"
        assert row["source_commit"]==meta["source_commit"]
        assert row["requested"]==m["requested"]==n
        assert row["retired"]==m["retired"]==int(re.search(r"cycles: (\d+)",raw[prefix+"reference.stderr"]).group(1))
        assert n//2<row["retired"]<=n and row["proof_log_t"]==e
        assert row["input_sha256"]==seed_hash and row["guest_sha256"]==data["guest_calibration"][f"e{e}.json"]["elf_sha256"]
        assert row["output_matches_reference"] and row["honest_accept"]
        assert row["vk_bytes"]<=4096
        assert row["rejections"] and all(row["rejections"].values())
        assert {"output","cross-key","request"}<=row["rejections"].keys()
        for name in ["reference","preprocess","prove","verify-0","verify-1","verify-2","verify-3","matched-warm"]:
            assert json.loads(raw[prefix+name+".json"])["returncode"]==0
        for name in ["reject-output","reject-key","reject-request","reject-cross-key-core"]:
            assert json.loads(raw[prefix+name+".json"])["returncode"]!=0
        for key in row["rejections"]:
            if key.startswith("proof-"):
                assert json.loads(raw[prefix+"reject-"+key+".json"])["returncode"]!=0
        warm=[float(v) for v in re.findall(r"\[verify-warm\].*? ([0-9.]+) ms ACCEPT",raw[prefix+"matched-warm.stderr"])]
        assert len(warm)==7 and m["verify_warm_ms"]==statistics.median(warm[1:])
        cold=[json.loads(raw[prefix+f"matched-cold-{i}.json"]) for i in range(5)]
        assert all(r["returncode"]==0 for r in cold)
        assert m["verify_cli_ms"]==statistics.median(r["wall_s"]*1000 for r in cold)
        core=raw[prefix+"reject-cross-key-core.stderr"]
        assert "REJECT" in core and "public program identity does not match" not in core
    warm_ratio=matched["rows"][-1]["verify_warm_ms"]/matched["rows"][0]["verify_warm_ms"]
    wall_ratio=matched["rows"][-1]["verify_cli_ms"]/matched["rows"][0]["verify_cli_ms"]
    retired_ratio=rows[-1]["retired"]/rows[0]["retired"]
    proof_ratio=max(b["proof_bytes"]/a["proof_bytes"] for a,b in zip(rows,rows[1:]))
    assert warm_ratio<=8 and wall_ratio<=8 and retired_ratio>=256 and proof_ratio<=2
    assert data["checks"]["cargo_build_exit"]==data["checks"]["cargo_test_exit"]==data["checks"]["selfcheck_exit"]==0
    assert data["checks"]["test_failed"]==0 and data["checks"]["selfcheck_summary"]=="PASS=14 FAIL=0 SKIP=0"
    print(f"RECORDED COHORT CHECK PASSED: retired_ratio={retired_ratio:.6f} warm_growth={warm_ratio:.6f} cli_growth={wall_ratio:.6f} max_proof_growth={proof_ratio:.6f}")

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("page",nargs="?",default=DEFAULT)
    check(parser.parse_args().page)
