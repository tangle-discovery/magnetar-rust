#!/usr/bin/env python3
"""Consume frozen proofs; never launch a prover. Output every byte by stage."""
import argparse
import base64
import collections
import gzip
import hashlib
import json
import struct
from pathlib import Path
import account
import model

HERE=Path(__file__).resolve().parent

def digest(b):
    return hashlib.sha256(b).hexdigest()

def terminal_ligerito(r,p):
    dims=p['dims'];r.take((len(dims)-1)*32,'folded_roots','hash');levels=[]
    for i,(mu,nu) in enumerate(dims):
        q=min(p['queries'],1<<(mu+p['log_inv_rate']));cols=1<<(nu+(i>0))
        r.take(q*cols*16,f'level_{i}_rows','F128')
        levels.append(dict(level=i,mu=mu,nu=nu,queries=q,columns_F128=cols,
                           row_bytes=q*cols*16,path_depth=mu+p['log_inv_rate'],
                           path_bytes=q*(mu+p['log_inv_rate'])*32))
    for lv in levels:r.take(lv['path_bytes'],f'level_{lv["level"]}_paths','merkle_path')
    r.fields(dims[0][0]*3,'sumcheck_rounds')
    r.fields(1<<dims[-1][0],'disclosed_terminal_oracle')
    r.fields(1,'w');r.done();return levels

def decode(b,vk,l,params,terminal):
    original=account.ligerito
    account.ligerito=terminal_ligerito if terminal else original
    try:
        return account.account(b,vk,l,params)
    finally:
        account.ligerito=original

def summarize(a):
    stages=[]
    # Outer header and section lengths are separate from inner codec framing.
    for s in a['sections']:
        cc=collections.Counter()
        for leaf in a['leaves']:
            if s['offset'] <= leaf['offset'] < s['offset']+s['bytes']:
                cc[leaf['kind']]+=leaf['bytes']
        assert sum(cc.values())==s['bytes']
        # Requested cycles is a semantic integer payload. Other u32 words
        # are codec metadata (length/count, poly id, version, presence flag).
        # Metadata is explicitly priced, never silently called field data.
        fr=cc.get('u32',0) if s['name']!='requested_cycles' else 0
        stages.append(dict(name=s['name'],offset=s['offset'],section_length_bytes=4,
                           section_bytes=s['bytes'],inner_framing_bytes=fr,
                           framing_definition='all internal u32 codec metadata; requested_cycles u32 is semantic payload',
                           payload_bytes=s['bytes']-fr,codec_bytes=dict(cc)))
    assert 16+sum(4+s['section_bytes'] for s in stages)==a['total_bytes']
    assert sum(a['codec_bytes'].values())==a['total_bytes']
    return {k:v for k,v in a.items() if k!='leaves'} | {'stage_codec_partition':stages}

def tape_counts(t):
    if len(t)<36:raise ValueError('short tape header')
    pos=32;n=struct.unpack_from('<I',t,pos)[0];pos+=4
    if n!=9:raise ValueError('nine sumchecks required')
    rows=[]
    for i in range(n):
        size=struct.unpack_from('<I',t,pos)[0];pos+=4;end=pos+size
        nr=struct.unpack_from('<I',t,pos)[0];pos+=4;degrees=[]
        for _ in range(nr):
            c=struct.unpack_from('<I',t,pos)[0];pos+=4+32*c;degrees.append(c-1)
        nf=struct.unpack_from('<I',t,pos)[0];pos+=4+32*nf
        if pos!=end or end>len(t):raise ValueError('sumcheck boundary')
        rows.append(dict(rounds=nr,degrees=degrees,finals=nf))
    if pos!=len(t):raise ValueError('unaccounted tape bytes')
    return rows

def analyze(repo,out):
    out.mkdir(parents=True,exist_ok=True)
    matched=json.loads((HERE/'baseline/matched-params.json').read_text())
    legacy={str(p['n']):p for p in map(json.loads,(HERE/'baseline/legacy-params.jsonl').read_text().splitlines())}
    inputs=[('before','artifacts/root-d/baseline/current-binding',22,matched['before'],False),
            ('after','artifacts/root-d/post-terminal/matched-binding',22,matched['after'],True),
            ('inherited-e20','artifacts/prover-rate/d/profile/e20',33,legacy,False)]
    res={};negative=0
    for name,folder,l,pp,term in inputs:
        root=repo/folder;b=(root/'proof.bin').read_bytes();vk=(root/'vk.bin').read_bytes()
        a=decode(b,vk,l,pp,term);res[name]=summarize(a)
        (out/(name+'-stages.json')).write_text(json.dumps(res[name],indent=2)+'\n')
        # Retain exact complete coverage as a compact CSV, no field values.
        csv='offset,bytes,codec,label\n'+''.join(f'{x["offset"]},{x["bytes"]},{x["kind"]},{x["label"]}\n' for x in a['leaves'])
        (out/(name+'-leaves.csv.gz.b64')).write_text(base64.b64encode(gzip.compress(csv.encode(),mtime=0)).decode()+'\n')
        for bad in [b[:-1],b+b'\0',b'FAIL'+b[4:]]:
            try:decode(bad,vk,l,pp,term)
            except (ValueError,IndexError,struct.error):negative+=1
            else:raise AssertionError('degraded whole-proof partition accepted')
        if name=='inherited-e20':
            s=next(s for s in a['sections'] if s['name']=='tape');t=b[s['offset']:s['offset']+s['bytes']]
            rr=tape_counts(t);mm=model.tape_shape(20,3)
            for raw,modeled in zip(rr,mm['sumchecks']):
                assert all(raw[k]==modeled[k] for k in raw)
            assert len(t)==mm['total_bytes']==40316
            (out/'inherited-tape.bin.gz.b64').write_text(base64.b64encode(gzip.compress(t,mtime=0)).decode()+'\n')
            (out/'inherited-tape-binding.json').write_text(json.dumps(dict(
                parent_proof_sha256=digest(b),parent_proof_bytes=len(b),
                tape_offset=s['offset'],tape_bytes=len(t),tape_sha256=digest(t),
                source_scope='Previously checked F256 Tape; pre-terminal PCS source; not the current repaired whole proof',
                parent_source=json.loads((root/'receipt.json').read_text())['source']),indent=2)+'\n')
    assert [res[k]['total_bytes'] for k in res]==[489492,504564,905332]
    before=res['before'];after=res['after']
    delta={s['name']:z['bytes']-s['bytes'] for s,z in zip(before['sections'],after['sections'])}
    assert sum(delta.values())==15072 and delta['Mosaic']==15072
    report=dict(status='REPRODUCED prior byte scopes; actual new 2^16 pair PENDING',
                full_proof_conservation=True,degraded_controls=negative,
                historical_pair=dict(before=489492,after=504564,delta=15072,stage_delta=delta),
                inherited_e20_bytes=905332,inherited_e20_tape_bytes=40316,
                prior_128_row_pair=dict(before=457236,after=460020,delta=2784,
                     scope='Retained previous checked scope; not remeasured by this invocation'),
                current_2p16_before='UNKNOWN; requested owner freeze',
                current_2p16_after='UNKNOWN; requested owner freeze',
                current_2p16_honest_rejection='UNKNOWN; owner receipts pending',
                source_model=model.tape_shape(16,3),security_bits_established=0,
                security_bits_target=120,open_dispute='c309bb08b9af',
                no_whole_prove_or_counter_run=True)
    (out/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    print('TAPE_BYTES_BASELINE_PASS before=489492 after=504564 delta=15072 inherited=905332 tape=40316 degraded='+str(negative))

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--repo',type=Path,required=True)
    ap.add_argument('--out',type=Path,default=HERE/'baseline');args=ap.parse_args()
    analyze(args.repo,args.out)
