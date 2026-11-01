#!/usr/bin/env python3
"""Run from the Knowledge store root; replay exact current and predecessor bytes.
Native verification is separately retained in native-decode logs and receipts.
"""
import base64
import copy
import hashlib
import json
from pathlib import Path
import re
import sys
import types

PREFIX=Path('pages/magnetar-rust-sandbox/artifacts/proof-size/accounting-current-j')


def unpack(path):
    raw=Path(path).read_text()
    match=re.fullmatch(r'```[^\n]*\n(.*)\n```\n?',raw,re.S)
    if match is None:raise ValueError('one complete fenced file required: '+str(path))
    return match.group(1)


def obj(name):return json.loads(unpack(PREFIX/(name+'.md')))
def binary(name):return base64.b64decode(unpack(PREFIX/(name+'.md')),validate=True)
def module(name,key):
    p=PREFIX/(name+'.md');m=types.ModuleType(key);m.__file__=str(p.resolve());sys.modules[key]=m
    exec(compile(unpack(p),str(p),'exec'),m.__dict__);return m


def main():
    account=module('account.py','account')
    legacy=module('legacy_account.py','legacy_account')
    validator=module('table_controls.py','table_controls')
    summary=obj('summary.json')
    for row in summary['comparisons']:
        mode=row['mode'];oldmode='baseline-range' if mode=='current-small' else 'baseline-e20'
        raw=binary(mode+'/proof.bin');before=binary(oldmode+'/proof.bin')
        stored=obj(mode+'/account.json');receipt=obj(mode+'/receipt.json')
        assert hashlib.sha256(raw).hexdigest()==row['after_proof_sha256']==stored['proof_sha256']
        assert hashlib.sha256(before).hexdigest()==row['before_proof_sha256']
        for name in ['proof.bin','vk.bin','seed.bin','guest.elf']:
            payload=binary(mode+'/'+name)
            path='artifacts/proof-size/accounting-current-j/'+mode+'/'+name
            assert receipt['files'][path]=={'bytes':len(payload),'sha256':hashlib.sha256(payload).hexdigest()}
        assert binary(mode+'/seed.bin')==binary(oldmode+'/seed.bin')
        assert obj(mode+'/public.json')==obj(oldmode+'/public.json')
        assert receipt['input_hex']==row['input_hex']==binary(mode+'/seed.bin').hex()
        validator.validate(raw,stored,stored['geometry'])
        geom=stored['geometry'] if mode=='current-small' else obj('baseline-e20/geometry.json')
        prior=legacy.parse(before,copy.deepcopy(geom))
        assert (len(before),len(raw),len(raw)-len(before))==(row['before_bytes'],row['after_bytes'],row['delta_bytes'])
        assert (prior['T'],prior['retired'])==(row['T'],row['retired'])
        assert sum(x['delta_bytes'] for x in row['categories'])==row['delta_bytes']
        for op in row['after_openings']:
            counted={}
            for leaf in stored['leaves']:
                if op['start']<=leaf['start']<op['end']:
                    assert leaf['end']<=op['end']
                    counted[leaf['kind']]=counted.get(leaf['kind'],0)+leaf['bytes']
            assert counted==op['categories'] and sum(counted.values())==op['bytes']
        for value in [None,True,float('nan'),-1]:
            bad=copy.deepcopy(stored);bad['proof_bytes']=value
            try:validator.validate(raw,bad,stored['geometry'])
            except (account.Reject,TypeError,ValueError):pass
            else:raise AssertionError('malformed table accepted')
        for cut in [0,15,len(raw)-1]:
            try:account.parse(raw[:cut],copy.deepcopy(stored['geometry']))
            except account.Reject:pass
            else:raise AssertionError('truncation accepted')
        print('CURRENT_KNOWLEDGE_REPLAY_PASS',len(raw),'before',len(before),'delta',len(raw)-len(before),'exact opening categories')


if __name__=='__main__':main()
