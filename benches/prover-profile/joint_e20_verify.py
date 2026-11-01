#!/usr/bin/env python3
"""Independently replay the archived joint-v5 e20 data and verifier, no prover."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--artifacts',type=Path,required=True);a=p.parse_args();out=a.artifacts.resolve()
    def load(rel):return json.loads((out/rel).read_text())
    def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
    f=load('freeze.json');r=load('receipt.json');meta=load('e20/native/meta.json');final=load('e20/native/final.json');trace=load('preflight-trace.json')
    assert r['status']=='JOINT_V5_EXACT_E20_HONEST_DIAGNOSTIC_COMPLETE' and final['complete'] is True and final['exit_code']==0
    assert meta['source']==f['source_commit']==r['source']
    assert trace['records']==1048576 and trace['retired_rv64i']==732652 and trace['halted_rows']==315924
    assert trace['active_micro_rows']+trace['halted_rows']==1048576
    assert sha(out/'input.bin')==f['input_sha256'] and sha(out/'program.elf')==f['E20_program_sha256']
    for name,digest in f['frozen_binaries'].items():assert sha(out/'frozen-bin'/name)==sha(out/'e20/frozen-bin'/name)==digest
    spec=importlib.util.spec_from_file_location('ruler',out/'source/reconcile_j.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    lines=lambda name:[json.loads(x) for x in (out/name).read_text().splitlines()]
    stage=m.reconcile(meta,final,lines('e20/native/events.jsonl'),lines('e20/native/samples.jsonl'),trace,f['source_commit'],20,'totalpcs-v5')
    assert stage==load('e20/stages.json')
    raw=(out/'e20/proof.bin').read_bytes();assert sha(out/'e20/proof.bin')==r['proof_sha256'];pos=16;size=60
    for _ in range(11):
        n,=struct.unpack_from('<I',raw,pos);size+=n;pos+=4+n;assert pos<=len(raw)
    assert pos==len(raw)==size==r['proof_bytes']
    assert (out/'selfcheck.exit').read_text().strip()=='0' and 'PASS=14 FAIL=0 SKIP=0' in (out/'selfcheck.log').read_text()
    public=load('e20/public.json');assert public['input']==f['input_hex'] and public['output']==trace['output']
    controls=[];binary=out/'frozen-bin/magnetar-verify';d=out/'e20'
    for label,proof,pub,key,cycles,expected in [
      ('honest',d/'proof.bin',d/'public.json',d/'vk.bin','1048576',0),
      ('byteflip',d/'verify-inputs/changed.bin',d/'public.json',d/'vk.bin','1048576',1),
      ('output',d/'proof.bin',d/'changed-public.json',d/'vk.bin','1048576',1),
      ('input',d/'proof.bin',d/'changed-input.json',d/'vk.bin','1048576',1),
      ('request',d/'proof.bin',d/'public.json',d/'vk.bin','1048575',1),
      ('cross-key',d/'proof.bin',d/'public.json',out/'gate/vk.bin','1048576',1),
    ]+[(name,d/(name+'.bin'),d/'public.json',d/'vk.bin','1048576',1) for name in ['source-G','source-ROM','source-RAM0','shared-terminal']]:
        q=subprocess.run([str(x) for x in [binary,'--vk',key,'--cycles',cycles,'--proof',proof,'--public',pub]],cwd=d/'verify-inputs',capture_output=True,text=True)
        assert q.returncode==expected,(label,q.returncode,q.stderr);controls.append({'control':label,'exit_code':q.returncode,'stderr':q.stderr})
    print(json.dumps({'status':'JOINT_E20_ARCHIVED_REPLAY_PASS','wall_s':final['elapsed_s'],'CPU_s':final['cpu_s'],'proof_bytes':len(raw),'source':f['source_commit'],
                     'controls':controls,'scope':'no new proof; established0/target120; inherited required claims and c309bb08b9af OPEN'},indent=2))
if __name__=='__main__':main()
