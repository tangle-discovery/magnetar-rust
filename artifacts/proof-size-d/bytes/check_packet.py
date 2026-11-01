#!/usr/bin/env python3
"""Independent rerun from Knowledge pages; no repo/toolchain needed for byte sums.

Native gate receipts are retained observations, not replayed by this file.
"""
import base64, gzip, hashlib, json, struct
from pathlib import Path
BASE=Path('pages/magnetar-rust-sandbox/artifacts/proof-size-d/bytes')
def page(name):
    s=(BASE/(name+'.md')).read_text();return s.split('\n```',1)[1].split('\n',1)[1].rsplit('\n```',1)[0]
def binary(name):return gzip.decompress(base64.b64decode(page(name)))
def data(name):return json.loads(page(name))
ns={'__name__':'byte_partition_module'};exec(compile(page('account.py'),'account.py','exec'),ns)
params={str(x['n']):x for x in map(json.loads,page('params.jsonl').splitlines())}
assert page('historical-25b/params.jsonl')==page('params.jsonl'),'historical schedule changed'
rows=[]
for name,l,hist in [('current-4096',20,False),('current-16384',20,False),('occupied-4096',25,False),('occupied-16384',27,False),('historical-25b',34,True)]:
    b=binary(name+'/proof.bin');vk=binary(name+'/vk.bin')
    result=ns['account'](b,vk,l,params,hist)
    assert result==data(name+'/anatomy.json'),name
    assert len(b)==sum(result['codec_bytes'].values())
    malformed=[b'',b[:-1],b+b'\x00',b'FAIL'+b[4:],b[:16]+struct.pack('<I',0xffffffff)+b[20:]]
    for bad in malformed:
        try:ns['account'](bad,vk,l,params,hist)
        except (ValueError,struct.error,IndexError):pass
        else:raise AssertionError('degraded proof accepted')
    try:ns['account'](b,vk,l+1,params,hist)
    except (ValueError,struct.error,IndexError):pass
    else:raise AssertionError('wrong geometry accepted')
    assert sum(x['bytes'] for x in result['leaves'][1:])!=len(b)
    if not hist:
        r=data(name+'/receipt.json');trace=r['trace'];assert trace['retired_rv64i']==result['retired_rv64i'];assert trace['padded_micro_rows']==result['padded_micro_rows']
        commands=r['commands'];assert [x['exit'] for x in commands]==[0,0,0,0,1,1,1,0,1,0]
        assert hashlib.sha256(b).hexdigest()==r['proof_sha256']
    rows.append({'case':name,'bytes':len(b),'Mosaic':result['sections'][-1]['bytes']})
print('KNOWLEDGE_BYTE_ACCOUNTING_PASS',json.dumps(rows,sort_keys=True))
print('35 degraded controls refused; native gate receipts retained separately; established security 0, target 120')
