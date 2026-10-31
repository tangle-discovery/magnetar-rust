#!/usr/bin/env python3
"""Compare native manifest public outputs with the commission's functions.

Uses the inherited referee's text-derived models for eleven workloads and
integer token/EVM transfer semantics for four. This is NOT a real EVM,
NIST-vector, Spike/QEMU or second-zkVM reference receipt.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path


def token(name, seed):
    limit=1<<256
    values=[int.from_bytes(seed[i:]+seed[:i],"little") for i in [0,8,16,24]]
    sender,recipient,amount,allowance=values
    if name=="erc20-mixed-block":
        balances=list(values);mask=0
        for i in range(8):
            src,dst=i%4,(i+1)%4
            amount=seed[i]
            if balances[src]>=amount and balances[dst]+amount<limit:
                balances[src]-=amount;balances[dst]+=amount;mask|=1<<i
        return mask.to_bytes(8,"little")+b"".join(v.to_bytes(32,"little") for v in balances)
    ok=sender>=amount
    if name!="evm-erc20-transfer":
        ok=ok and recipient+amount<limit
    if name=="erc20-transfer-from":
        ok=ok and allowance>=amount
    if ok:
        sender-=amount;recipient=(recipient+amount)%limit
        if name=="erc20-transfer-from":
            allowance-=amount
    out=int(ok).to_bytes(8,"little")+sender.to_bytes(32,"little")+recipient.to_bytes(32,"little")
    if name=="erc20-transfer-from":
        out+=allowance.to_bytes(32,"little")
    return out


def main():
    p=argparse.ArgumentParser();p.add_argument("--repo",type=Path,required=True);p.add_argument("--battery",type=Path,required=True);p.add_argument("--out",type=Path,required=True);a=p.parse_args()
    modelpath=a.repo/"scripts/referee/models.py"
    spec=importlib.util.spec_from_file_location("referee_models",modelpath)
    models=importlib.util.module_from_spec(spec);spec.loader.exec_module(models)
    summary=json.loads((a.battery/"summary.json").read_text());rows=[]
    for case in summary["rows"]:
        if not case["case"].startswith("manifest-"):
            continue
        name=case["case"][len("manifest-"):];seed=bytes.fromhex(case["seed_hex"])
        expected=models.MODELS[name](seed) if name in models.MODELS else token(name,seed)
        got=json.loads((a.battery/case["case"]/"public.json").read_text())["output"]
        rows.append(dict(workload=name,seed_hex=seed.hex(),expected_hex=expected.hex(),actual_hex=got,matches=expected.hex()==got))
    out=dict(models_sha256=hashlib.sha256(modelpath.read_bytes()).hexdigest(),rows=rows,
             scope="commission function comparison only; external-reference regimes unassessed")
    a.out.write_text(json.dumps(out,indent=2)+"\n")
    ok=len(rows)==15 and all(r["matches"] for r in rows)
    print(f"COMMISSION_OUTPUTS {sum(r['matches'] for r in rows)}/{len(rows)}")
    return int(not ok)


if __name__=="__main__":
    raise SystemExit(main())
