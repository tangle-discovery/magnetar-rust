#!/usr/bin/env python3
import csv
import io
import json
from pathlib import Path
import sys

NAMES={f"{kind}_{s}_{case}" for kind,seqs in [("regs",range(3)),("ram",range(2))]
       for s in seqs for case in ("honest","changed_bit","changed_round")}
def assess(raw):
    reader=csv.DictReader(io.StringIO(raw),delimiter="\t")
    if reader.fieldnames!=["case","consumer_accept","residual_mismatches"]:
        raise ValueError("wrong trace header")
    rows=list(reader)
    if len(rows)!=15 or {r["case"] for r in rows}!=NAMES:
        raise ValueError("missing/duplicate trace cases")
    for r in rows:
        if r["consumer_accept"] not in ("true","false") or not r["residual_mismatches"].isdigit():
            raise ValueError("noncanonical trace counts")
        accepted=r["consumer_accept"]=="true" and int(r["residual_mismatches"])==0
        if accepted!=r["case"].endswith("_honest"):
            raise ValueError("wrong trace verdict: "+r["case"])
    return {"honest_address_sequences":5,"rejected_mutations":10,"scope":"CPU address linkage on real trace; C3 integration pending"}

if __name__=="__main__":
    raw=Path(sys.argv[1]).read_text()
    result=assess(raw)
    for bad in [raw.replace("changed_bit\tfalse","changed_bit\ttrue",1),
                "\n".join(raw.splitlines()[:-1]),raw.replace("\t0","\tNaN",1),"PASS\n"]:
        try:assess(bad)
        except (ValueError,TypeError):continue
        raise AssertionError("trace scorer accepted degraded data")
    result["scorer_canaries_rejected"]=4
    print(json.dumps(result,sort_keys=True))
