#!/usr/bin/env python3
"""Passive source-premise check and exact costs of a proposed terminal repair.

This never constructs invalid production proofs. It checks the required
interface, runs the isolated defensive consumer's genuine native controls and
reports the current complete bound as UNKNOWN. --require-source-premise exits1
until the actual source supplies a fixed authenticated terminal-table consumer.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'artifacts/noninteractive-b'
SOURCE='crates/mpcs/src/evalarg.rs'
SOURCE_SHA='208a72c6537f80c38d2a3978f0314a9d1ed61409f8e6a60a84472af2af31362d'

def sha(b):return hashlib.sha256(b).hexdigest()

def native_evidence(source_files,log,receipt):
    if set(receipt.get('files_sha256',{}))!=set(source_files):
        raise ValueError('missing native source binding')
    for name in source_files:
        if sha((ROOT/name).read_bytes())!=receipt['files_sha256'][name]:
            raise ValueError('native source drift: '+name)
    if receipt.get('exit')!=0 or sha(log)!=receipt.get('log_sha256'):
        raise ValueError('native terminal log provenance mismatch')
    matches=re.findall(rb'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored',log)
    if matches!=[(b'6',b'0',b'0')]:raise ValueError('missing genuine terminal controls')
    return 6

def body(text,name):
    m=re.search(r'\bfn '+re.escape(name)+r'\s*\(',text)
    if not m:raise ValueError('missing source function '+name)
    a=text.index('{',m.start());i=a+1;depth=1
    while depth:
        depth+=(text[i]=='{')-(text[i]=='}');i+=1
    return text[a+1:i-1]

def source_premise(source):
    verify=body(source,'verify')
    fields=re.search(r'pub struct LigeritoProof \{(.*?)\n\}',source,re.S)
    if not fields:raise ValueError('missing proof interface')
    uses=[x.strip() for x in verify.splitlines() if re.search(r'\bproof\.w\b',x)]
    # This is a pinned passive interface observation, never a generic theorem
    # recognizer. Changed production code requires fresh semantic review.
    if uses!=['proof.w.mul(g_final) == claim']:
        raise ValueError('terminal source changed: semantic re-audit required')
    return {'terminal_scalar_uses':uses,'proof_interface':fields[1].strip(),
            'fixed_terminal_table_premise':'MISSING',
            'source_oracle_budget_applicable':False,
            'reason':'final scalar equality does not discharge the fixed-table terminal evaluation premise',
            'complete_bound':'UNKNOWN'}

def code_size(row):
    dims=row['dims'];q=row['queries'];rate=row['rate_log'];n=row['n']
    size=32*(len(dims)-1)+96*dims[0][0]+32
    for i,(mu,nu) in enumerate(dims):
        s=min(q,1<<(mu+rate))
        size+=s*((1<<(nu+(i>0)))*16+(mu+rate)*32)
    mu=dims[-1][0]
    added=32*(1<<mu);removed=96*mu+32;delta=added-removed
    return {'table_log_len':n,'dims':dims,'terminal_mu':mu,
            'current_raw_PCS_payload_bytes':size,'proposed_terminal_vector_bytes':added,
            'removed_tail_round_and_scalar_bytes':removed,'raw_PCS_payload_delta_bytes':delta,
            'proposed_raw_PCS_payload_bytes':size+delta,
            'scope':'payload model for unchanged geometry/root/row/path fields; outer codec version and proof-wide size require root integration'}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--native',action='store_true')
    p.add_argument('--require-source-premise',action='store_true')
    a=p.parse_args()
    data=(ROOT/SOURCE).read_bytes()
    if sha(data)!=SOURCE_SHA:raise ValueError('production source drift; re-audit required')
    source=source_premise(data.decode())
    logs=(OUT/'native-extractor.log').read_text()
    native=[json.loads(m[1]) for m in re.finditer(r'^NATIVE_PARAMS_B (\{[^\n]+\})$',logs,re.M)]
    if len(native)!=31:raise ValueError('missing native parameter output')
    cost=[code_size(x) for x in sorted(native,key=lambda x:x['n'])]
    if code_size({'n':6,'queries':149,'rate_log':3,'dims':[[0,6]]})['raw_PCS_payload_delta_bytes']!=0:
        raise ValueError('zero-dimension size control failed')
    if code_size({'n':36,'queries':149,'rate_log':3,'dims':[[30,6],[25,5],[20,5],[15,5]]})['raw_PCS_payload_delta_bytes']!=1047104:
        raise ValueError('envelope size control failed')
    source_files=list(json.loads((ROOT/'artifacts/noninteractive-a/source-bindings.json').read_text())['files'])
    source_files+=['artifacts/noninteractive-b/terminal-consumer.rs','crates/mpcs/tests/noninteractive_terminal_b.rs']
    if a.native:
        cargo=shutil.which('cargo') or '/home/agent/.cargo/bin/cargo'
        env=dict(os.environ);env.pop('RUSTC_WRAPPER',None)
        env['PATH']=str(Path(cargo).parent)+os.pathsep+env.get('PATH','')
        argv=[cargo,'test','--release','--offline','--locked','-p','mpcs','--test','noninteractive_terminal_b','--','--nocapture']
        run=subprocess.run(argv,cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        (OUT/'native-terminal.log').write_bytes(run.stdout)
        if run.returncode or b'test result: ok. 6 passed; 0 failed; 0 ignored' not in run.stdout:
            raise ValueError('native terminal consumer controls failed')
        nr={'argv':argv,'exit':run.returncode,'log_sha256':sha(run.stdout),
            'files_sha256':{f:sha((ROOT/f).read_bytes()) for f in source_files}}
        (OUT/'terminal-native-receipt.json').write_text(json.dumps(nr,indent=2)+'\n')
    nr=json.loads((OUT/'terminal-native-receipt.json').read_text())
    native_log=(OUT/'native-terminal.log').read_bytes()
    count=native_evidence(source_files,native_log,nr)
    for label,bad in [('missing_binding',dict(nr,files_sha256={})),
                      ('wrong_log_digest',dict(nr,log_sha256='0'*64)),
                      ('failed_native_process',dict(nr,exit=1))]:
        try:native_evidence(source_files,native_log,bad)
        except ValueError:pass
        else:raise ValueError('degraded native receipt accepted: '+label)
    files=[SOURCE,'artifacts/noninteractive-b/terminal-consumer.rs','crates/mpcs/tests/noninteractive_terminal_b.rs',
           'artifacts/noninteractive-b/native-terminal.log','artifacts/noninteractive-b/check-terminal-b.py']
    receipt={'schema':'magnetar.terminal-premise-b.v1','protocol_source_commit':'f1b9fcf',
             'evidence_head':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
             'source_premise':source,'native_terminal_controls':count,'native_receipt_refusals':3,
             'native_receipt_sha256':sha((OUT/'terminal-native-receipt.json').read_bytes()),
             'files_sha256':{f:sha((ROOT/f).read_bytes()) for f in files},'native_schedule_costs':cost,
             'production_files_changed':False,'root_review_and_integration':'PENDING',
             'quantum_row_commitment_extraction':'UNKNOWN','concrete_noninteractive_compiler':'UNKNOWN',
             'complete_bound':'UNKNOWN'}
    (OUT/'terminal-receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print('TERMINAL_INTERFACE_CONTROLS_PASS; native=6; production_premise=MISSING')
    print('candidate PCS budget applicability=WITHDRAWN; arithmetic remains hypothetical')
    print('n36_terminal_payload_delta_bytes=1047104; codec/transcript integration=PENDING')
    print('complete bound=UNKNOWN; quantum row extraction and NI compiler=UNKNOWN')
    return 1 if a.require_source_premise else 0

if __name__=='__main__':
    try:raise SystemExit(main())
    except (ValueError,KeyError,TypeError,FileNotFoundError) as e:
        print('TERMINAL_INTERFACE_REJECT: '+str(e));raise SystemExit(2)
