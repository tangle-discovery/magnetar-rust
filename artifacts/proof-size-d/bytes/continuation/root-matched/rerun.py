#!/usr/bin/env python3
"""Remeasure root's immutable proof pages; native logs are separate observations."""
import base64
import gzip
import hashlib
import json
from pathlib import Path
import struct

BASE=Path('pages/magnetar-rust-sandbox')
OWN='artifacts/proof-size-d/bytes/continuation/root-matched/'
def body(path):
    s=(BASE/path).read_text()
    return s.split('\n```',1)[1].split('\n',1)[1].rsplit('\n```',1)[0]
def binary(path):
    return gzip.decompress(base64.b64decode(body(path)))
def data(path):
    return json.loads(body(path))
def digest(value):
    return hashlib.sha256(value).hexdigest()

def terminal(ns):
    def ligerito(r,p):
        dims=p['dims'];r.take((len(dims)-1)*32,'folded_roots','hash');levels=[]
        for i,(mu,nu) in enumerate(dims):
            q=min(p['queries'],1<<(mu+p['log_inv_rate']));cols=1<<(nu+(i>0))
            r.take(q*cols*16,f'level_{i}_rows','F128')
            levels.append(dict(level=i,mu=mu,nu=nu,queries=q,columns_F128=cols,row_bytes=q*cols*16,
                path_depth=mu+p['log_inv_rate'],path_bytes=q*(mu+p['log_inv_rate'])*32))
        for lv in levels:r.take(lv['path_bytes'],f'level_{lv["level"]}_paths','merkle_path')
        r.fields(dims[0][0]*3,'sumcheck_rounds')
        r.fields(1<<dims[-1][0],'disclosed_terminal_oracle');r.fields(1,'w');r.done()
        return levels
    ns['ligerito']=ligerito

report=data(OWN+'report.json.md');params=data(OWN+'params.json.md')
source=body('artifacts/proof-size-d/bytes/account.py.md')
results={};controls=0
for case,folder in [('before','artifacts/root-d/baseline/current-binding/'),
                    ('after','artifacts/root-d/post-terminal/matched-binding/')]:
    ns={'__name__':'account_module'};exec(compile(source,'account.py','exec'),ns)
    if case=='after':terminal(ns)
    b=binary(folder+'proof.bin.md');vk=binary(folder+'vk.bin.md');seed=binary(folder+'input.bin.md')
    public=body(folder+'public.json.md').encode()
    for name,value in [('proof.bin',b),('vk.bin',vk),('input.bin',seed),('public.json',public)]:
        expected=report['cases'][case]['original_files'][name]
        assert digest(value)==expected['sha256'] and len(value)==expected['bytes']
    assert seed.hex()=='1e4d995c752dd3888a5f6dfabe648af6a5b40ed2fb52f046d0ce6a0d03d7c2da'
    assert json.loads(public)['program']==report['elf']['sha256']
    d=ns['account'](b,vk,22,params[case]);results[case]=d
    saved=json.loads(gzip.decompress(base64.b64decode(body(OWN+case+'-anatomy.json.md'))))
    assert saved==d
    assert d['retired_rv64i']==258 and d['padded_micro_rows']==512 and d['requested_cycles']==8192
    assert sum(x['bytes'] for x in d['leaves'])==sum(d['codec_bytes'].values())==len(b)
    for bad in [b[:-1],b+b'\0',b'FAIL'+b[4:]]:
        try:ns['account'](bad,vk,22,params[case])
        except (ValueError,IndexError,struct.error):controls+=1
        else:raise AssertionError('degraded accounting accepted')
before=results['before'];after=results['after']
assert (before['total_bytes'],after['total_bytes'])==(489492,504564)
assert before['framing_bytes']==after['framing_bytes']==60
assert before['sections'][-1]['bytes']==271752 and after['sections'][-1]['bytes']==286824
assert [x['bytes'] for x in before['sections'][:-1]]==[x['bytes'] for x in after['sections'][:-1]]
assert sum(x['bytes'] for x in after['leaves'] if 'disclosed_terminal_oracle' in x['label'])==16448
assert report['delta_bytes']==after['total_bytes']-before['total_bytes']==15072
assert sum(report['section_delta'].values())==15072
print('ROOT_MATCHED_BYTES_KNOWLEDGE_PASS before=489492 after=504564 delta=15072 all_Mosaic degraded='+str(controls))

# Consume the prover team's immutable 2^20 bytes; no duplicate proof is made.
owner='artifacts/prover-rate/d/profile/encoded/'
b=binary(owner+'e20__proof.bin.gz.b64.md');vk=binary(owner+'e20__vk.bin.gz.b64.md')
assert digest(b)=='600d655f9dba6b2eefef5fc8de9b2be0ad9bdf709e8fa972c98377d7292a612f'
assert digest(vk)=='7663558fae98652a5c41412264fd4f4f5b9a157b2f073e2039c15738a27a5e0b'
seed=binary(owner+'input.bin.gz.b64.md')
assert seed.hex()=='cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2'
elf=binary(owner+'guests__scale__bin__fibonacci-scale.e20.elf.gz.b64.md')
assert digest(elf)=='a69fac2dd6cc0b9afe9d6d70dce7931f7ccad2f6e97852b6286ba3b46ee0ce66'
ns={'__name__':'account_module'};exec(compile(source,'account.py','exec'),ns)
old_params={str(p['n']):p for p in map(json.loads,body('artifacts/proof-size-d/bytes/params.jsonl.md').splitlines())}
d=ns['account'](b,vk,33,old_params)
saved=json.loads(gzip.decompress(base64.b64decode(body(OWN+'e20-anatomy.json.md'))))
assert saved==d
assert d['total_bytes']==905332 and d['sections'][-1]['bytes']==566152
assert d['requested_cycles']==d['padded_micro_rows']==1048576 and d['retired_rv64i']==732652
assert d['total_bytes']-599*1024==291956
for bad in [b[:-1],b+b'\0',b'FAIL'+b[4:]]:
    try:ns['account'](bad,vk,33,old_params)
    except (ValueError,IndexError,struct.error):controls+=1
    else:raise AssertionError('degraded e20 accounting accepted')
print('PROOF_BYTES_CONTINUATION_PASS inherited_e20=905332 Mosaic=566152 root_delta=15072 degraded='+str(controls))
print('Immutable owner pages reused; native controls retained as separate observations; established security0,target120')
