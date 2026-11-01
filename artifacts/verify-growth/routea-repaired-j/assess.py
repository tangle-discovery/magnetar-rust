#!/usr/bin/env python3
"""Recompute bounded and paired evidence verdicts; incomplete or NaN is never a pass."""
import argparse
import copy
import hashlib
import json
import math
from pathlib import Path
import re
import statistics
import struct

HERE = Path(__file__).resolve().parent


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def number(value):
    require(type(value) in (int, float) and math.isfinite(value) and value >= 0, 'missing/nonfinite/negative resource measurement')
    return value


def command(doc, directory, label, expected=0):
    rows = [r for r in doc['commands'] if r['label'] == label]
    require(len(rows) == 1, 'missing/duplicate command '+label)
    r = rows[0]
    require(r['status'] == 'FINISHED', 'unfinished '+label)
    require(r['exit'] == 0 if expected == 0 else r['exit'] > 0, 'wrong native exit '+label)
    for key in ['wall_s', 'cpu_s', 'peak_rss_bytes']: number(r[key])
    log = directory/r['log']
    require(sha(log) == r['log_sha256'], 'changed log '+label)
    return r, log.read_text()


def proof(folder, k, expected_hash):
    raw = (folder/'proof.bin').read_bytes()
    require(sha(folder/'proof.bin') == expected_hash, 'proof hash mismatch')
    magic, version, log_t, retired, request_len, requested = struct.unpack_from('<4sIIIII', raw)
    require(magic == b'MAGP' and version == 1 and log_t == k and request_len == 4 and requested == 1<<k, 'wrong proof geometry/request')
    require((1<<(k-1)) < retired <= 1<<k, 'short/invalid actual retirement')
    public = json.loads((folder/'public.json').read_text())
    require(public['input'] == 'c8b59506d55185f43f8e46451f43e8adbf4439df7102a668a35f37edbc6af222' and bool(public['output']), 'wrong input/output')
    return len(raw), retired


def bounded(doc, directory):
    require(doc['status'] == 'FINISHED', 'bounded run unfinished')
    _, log = command(doc,directory,'selfcheck')
    require(re.search(r'^PASS=\d+ FAIL=0 SKIP=0$',log,re.M), 'selfcheck failures/skips')
    _, log = command(doc,directory,'current-binding')
    require('NATIVE_CURRENT_BINDING_PASS' in log,'binding not executed')
    _, log = command(doc,directory,'budget-table')
    require('STRICT_REQUESTED_BUDGET_PASS' in log,'budget table not executed')
    sizes = []
    for k in [12,14]:
        rung = next(r for r in doc['rungs'] if r['k']==k)
        size, retired = proof(directory/f'e{k}',k,rung['proof_sha256'])
        require(size == rung['proof_bytes'] and retired == rung['retired'], 'rung metadata mismatch')
        sizes.append(size)
        _, text = command(doc,directory,f'e{k}-honest')
        require('ACCEPT' in text,'honest acceptance absent')
        for name in ['modified','wrong-output','cross-key','budget-minus','budget-plus','changed-request-and-flag']:
            _, text = command(doc,directory,f'e{k}-{name}','reject')
            require('REJECT' in text,'rejection absent '+name)
        require('RoundSumMismatch' in text,'changed request not transcript checked')
    ratio = sizes[1]/sizes[0]
    require(ratio <= 2,'4x proof growth exceeds 2x')
    return {'bounded':'PASS','proof_growth_4x':ratio}


def pair(doc, directory):
    require(doc['status'] == 'FINISHED','pair unfinished')
    require({r['k'] for r in doc['rungs']} == {12,20},'pair incomplete')
    medians, compute, retirements = {}, {}, {}
    for k in [12,20]:
        rung = next(r for r in doc['rungs'] if r['k']==k)
        _, retirements[k] = proof(directory/f'e{k}',k,rung['hashes']['proof.bin'])
        rows = []
        for i in range(8):
            row, text = command(doc,directory,f'e{k}-verify-{i}')
            require('ACCEPT' in text,'honest acceptance absent')
            if i: rows.append(row)
        medians[k] = {m:statistics.median(number(r[m]) for r in rows) for m in ['wall_s','cpu_s','peak_rss_bytes']}
        compute[k] = []
        for i in range(3):
            _, text = command(doc,directory,f'e{k}-warm-{i}')
            runs = re.findall(r'\[verify-warm\] run (\d+)/8 ([0-9.]+) ms ACCEPT', text)
            require(len(runs)==8 and [int(i) for i,t in runs] == list(range(1,9)), 'incomplete warm run')
            compute[k].extend(number(float(t)) for i,t in runs if int(i)>1)
        for name in ['honest','modified','wrong-output','cross-key','budget-minus','budget-plus','changed-request-and-flag']:
            _, text = command(doc,directory,f'e{k}-{name}',0 if name=='honest' else 'reject')
            require(('ACCEPT' if name=='honest' else 'REJECT') in text,'control log absent')
    wall = medians[20]['wall_s']/medians[12]['wall_s']
    cm = {k:statistics.median(v) for k,v in compute.items()}
    warm = cm[20]/cm[12]
    require(wall<=8 and warm<=8,'256x verification growth exceeds 8x')
    return {'paired':'PASS','wall_growth':wall,'warm_growth':warm,'medians':medians,'median_compute_ms':cm,'retirement_ratio':retirements[20]/retirements[12],'padded_trace_ratio':256}


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--require-pair',action='store_true')
    p.add_argument('--calibrate',action='store_true')
    a=p.parse_args()
    bd=HERE/'bounded-v2'
    doc=json.loads((bd/'bounded.json').read_text())
    result=bounded(doc,bd)
    if a.calibrate:
        variants=[]
        x=copy.deepcopy(doc);x['status']='RUNNING';variants.append(x)
        x=copy.deepcopy(doc);next(r for r in x['commands'] if r['label']=='e12-honest')['wall_s']=float('nan');variants.append(x)
        x=copy.deepcopy(doc);x['commands']=[r for r in x['commands'] if r['label']!='e14-honest'];variants.append(x)
        x=copy.deepcopy(doc);next(r for r in x['commands'] if r['label']=='e12-modified')['exit']=0;variants.append(x)
        rejected=0
        for x in variants:
            try: bounded(x,bd)
            except ValueError: rejected+=1
        require(rejected==len(variants),'degraded receipt accepted')
        try: pair({'status':'RUNNING','wall_growth':1},HERE/'recovery')
        except ValueError: rejected+=1
        require(rejected==5,'partial pair accepted')
        result['calibration']='known-good accepted; 5 degraded receipts rejected'
    pd=HERE/'recovery'
    if (pd/'pair.json').exists():
        candidate=json.loads((pd/'pair.json').read_text())
        if candidate['status']=='FINISHED': result.update(pair(candidate,pd))
        elif a.require_pair: raise ValueError('Repaired-source 256x growth: UNKNOWN pending completed matched proofs')
    elif a.require_pair: raise ValueError('Repaired-source 256x growth: UNKNOWN pending completed matched proofs')
    if 'paired' not in result: result['paired']='UNKNOWN'
    print(json.dumps(result,indent=2))
    print('REPAIRED_EVIDENCE_ASSESSED_PAIR_PASS' if result['paired']=='PASS' else 'REPAIRED_EVIDENCE_ASSESSED_BOUNDED_PASS_FULL256_UNKNOWN')


if __name__=='__main__': main()
