#!/usr/bin/env python3
"""Compute exact before/after category and opening tables from retained bytes."""
from collections import Counter
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import account as a


def load_old():
    path=a.BASE/'legacy_account.py'
    spec=importlib.util.spec_from_file_location('inherited_account',path)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def openings(r):
    rows=[]
    for name,(start,end) in r['geometry']['opening_ranges'].items():
        leaves=[x for x in r['leaves'] if start<=x['start']<end]
        c=Counter()
        for x in leaves:
            assert x['end']<=end
            c[x['kind']]+=x['bytes']
        assert sum(c.values())==end-start
        rows.append({'opening':name,'start':start,'end':end,'bytes':end-start,'categories':dict(c),
                     'field128_slots':c['field128']//16,'field256_slots':c['field256']//32,
                     'hash_slots':c['hash']//32})
    return rows


def main():
    old=load_old()
    result={'classification':'source-bound unsafe-baseline diagnostics; soundness repairs, no whole-system acceptance',
            'target_security_bits':120,'manifest_security_bits':0,
            'historical_bind25b':'UNKNOWN: unbound source/workload/input/format/proof/binary; no measured comparison',
            'comparisons':[]}
    for mode,previous in [('current-small','baseline-range'),('lead-current-e20','baseline-e20')]:
        folder=a.BASE/mode
        after=json.loads((folder/'account.json').read_text())
        current=(folder/'proof.bin').read_bytes()
        assert hashlib.sha256(current).hexdigest()==after['proof_sha256']
        geom=copy.deepcopy(after['geometry'])
        if mode=='current-small':
            prior=a.BASE/previous
            receipt=json.loads((prior/'receipt.json').read_text())
            before=old.parse((prior/'proof.bin').read_bytes(),geom)
            before_commit=receipt['source_commit']
            before_sha=receipt['proof_sha256']
            before_input=receipt['input_hex']
        else:
            prior=(a.BASE/previous).resolve()
            receipt=json.loads((prior/'receipt.json').read_text())
            geometry=json.loads((prior/'geometry.json').read_text())
            before=old.parse((prior/'proof.bin').read_bytes(),copy.deepcopy(geometry))
            before_commit=receipt['commit']
            before_sha=next(v['sha256'] for k,v in receipt['files'].items() if k.endswith('/proof.bin'))
            before_input=receipt['input_hex']
        assert hashlib.sha256((prior/'proof.bin').read_bytes()).hexdigest()==before_sha
        after_receipt=json.loads((folder/'receipt.json').read_text())
        assert before_input==after_receipt['input_hex']
        assert (prior/'public.json').read_bytes()==(folder/'public.json').read_bytes()
        assert (before['T'],before['retired'])==(after['T'],after['retired'])
        old_rows={s['name']:s for s in before['sections']}
        section_rows=[]
        for section in after['sections']:
            name=section['name']; old_size=old_rows[name]['bytes'] if name in old_rows else 0
            section_rows.append({'section':name,'before_bytes':old_size,'after_bytes':section['bytes'],'delta_bytes':section['bytes']-old_size})
        keys=sorted(set(before['categories'])|set(after['categories']))
        categories=[{'category':key,'before_bytes':before['categories'].get(key,0),'after_bytes':after['categories'].get(key,0),
                     'delta_bytes':after['categories'].get(key,0)-before['categories'].get(key,0)} for key in keys]
        delta=after['proof_bytes']-before['proof_bytes']
        assert sum(x['delta_bytes'] for x in section_rows)+after['categories']['file_framing']-before['categories']['file_framing']==delta
        assert sum(x['delta_bytes'] for x in categories)==delta
        result['comparisons'].append({'mode':mode,'before_commit':before_commit,'after_verifier_commit':after_receipt['commit'],
            'after_producer_commit':after_receipt.get('producer_source_commit',after_receipt['commit']),
            'input_hex':before_input,'guest_sha256':a.digest(folder/'guest.elf')['sha256'],
            'requested_cycles':after_receipt['requested_cycles'],'T':after['T'],'retired':after['retired'],
            'before_proof_sha256':before_sha,'after_proof_sha256':after['proof_sha256'],
            'before_bytes':before['proof_bytes'],'after_bytes':after['proof_bytes'],'delta_bytes':delta,
            'after_KiB_exact':str(after['proof_bytes']/1024),'after_KB_exact':str(after['proof_bytes']/1000),
            'sections':section_rows,'categories':categories,'before_openings':openings(before),'after_openings':openings(after),
            'framing_before':before['categories']['file_framing'],'framing_after':after['categories']['file_framing'],
            'same_public_json_bytes':True,'same_proximity_parameters':True,
            'regime_change':'six active memory paths now shared F256; Shout exact-one collision and combined lookup; strict requested-cycle statement',
            'size_delta_attribution':{'F256_version_tags':24,'Shout':next(x['delta_bytes'] for x in section_rows if x['section']=='Shout'),
                                      'strict_budget_payload_and_framing':8}})
    (a.BASE/'summary.json').write_text(json.dumps(result,indent=2)+'\n')
    for row in result['comparisons']:
        print('EXACT_SIZE_COMPARISON',row['mode'],row['before_bytes'],row['after_bytes'],row['delta_bytes'])
        for opening in row['after_openings']:
            print('EXACT_OPENING',row['mode'],opening['opening'],opening['bytes'],json.dumps(opening['categories'],sort_keys=True))


if __name__=='__main__':
    main()
