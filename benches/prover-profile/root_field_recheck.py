#!/usr/bin/env python3
"""Recheck the eighteen-stage root-bound result without generating a proof."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'artifacts/prover-rate/d/field-accounting/root-6d6a'

def main():
    def load(p):return json.loads(p.read_text())
    def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
    freeze=load(OUT/'count-freeze.json');identity=load(OUT/'root-timing/identity.json')
    assert freeze['production_source']==identity['source']=='6d6a5c584ee55bc582b336858ce01c70f4e126e7'
    assert sha(OUT/'frozen-count-bin/magnetar-prove')==freeze['instrumented_binary_sha256']
    assert sha(OUT/'program.elf')==identity['elf_sha256'] and sha(OUT/'seed.bin')==identity['input_sha256']
    assert load(OUT/'root-timing/native/final.json')['elapsed_s']==62.74291427400021
    c=load(OUT/'counts-root-schema.json');r=load(OUT/'receipt.json')
    assert c['production_source']==freeze['production_source']
    assert c['timing_scope']=='separate-instrumented-run' and c['trace_rows']==65536
    assert len(c['stages'])==18 and all(v and all(type(n) is int and n>=0 for n in v.values()) for v in c['stages'].values())
    assert c['whole']=={k:sum(v[k] for v in c['stages'].values()) for k in c['whole']}
    assert sha(OUT/'counts.jsonl')==c['snapshots_sha256']==r['snapshots_sha256']
    assert sha(OUT/'proof.bin')==r['proof_sha256']
    assert sha(OUT/'counts-root-schema.json')==r['root_counts_sha256']
    assert len(load(OUT/'export-controls.json')['rejected'])==11
    s=importlib.util.spec_from_file_location('root_core',OUT/'core_costs.py');m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
    assert m.summarize(load(OUT/'root-timing/stages.json'),c)==load(OUT/'core-costs-with-counts.json')
    controls=[]
    verify=OUT/'verify-inputs';binary=(OUT/'root-frozen-bin/magnetar-verify').resolve()
    assert sha(binary)==identity['binary_hashes']['magnetar-verify']
    for label,proof,public,cycles,expected in [
        ('honest','proof.bin','public.json','65536',0),
        ('changed-proof','changed-proof.bin','public.json','65536',1),
        ('changed-public','proof.bin','changed-public.json','65536',1),
        ('changed-request','proof.bin','public.json','65535',1),
    ]:
        p=subprocess.run([str(binary),'--vk','vk.bin','--cycles',cycles,'--proof',proof,'--public',public],cwd=verify,capture_output=True,text=True)
        assert p.returncode==expected,(label,p.returncode,p.stderr)
        controls.append({'control':label,'exit_code':p.returncode,'stderr':p.stderr})
    print(json.dumps({'status':'ROOT_FIELD_ACCOUNTING_RECHECK_PASS','trace_rows':65536,
                     'source':c['production_source'],'stages':18,'whole':c['whole'],
                     'root_core_status':'MEASURED_SEPARATELY','native_controls':controls,
                     'scope':'no release prove; hierarchy counts must not be summed; target120/established0; claims OPEN'},indent=2))

if __name__=='__main__':main()
