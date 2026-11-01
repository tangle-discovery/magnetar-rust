#!/usr/bin/env python3
"""Rerun partitions and require malformed inputs to fail, using saved proofs."""
import importlib.util, json, struct
from pathlib import Path
P=Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('bytes_account',P/'account.py');m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
params={str(x['n']):x for x in map(json.loads,(P/'params.jsonl').read_text().splitlines())}
rows=[]
for name,l,hist in [('current-4096',20,False),('current-16384',20,False),('occupied-4096',25,False),('occupied-16384',27,False),('historical-25b',34,True)]:
    d=P/name;b=(d/'proof.bin').read_bytes();vk=(d/'vk.bin').read_bytes()
    a=m.account(b,vk,l,params,hist)
    expected=json.loads((d/'anatomy.json').read_text())
    assert a==expected,(name,'saved partition mismatch')
    failures=[]
    malformed=[('missing',b''),('truncated',b[:-1]),('trailing',b+b'\x00'),('bad_magic',b'FAIL'+b[4:]),('oversize_section',b[:16]+struct.pack('<I',0xffffffff)+b[20:])]
    for label,data in malformed:
        try:m.account(data,vk,l,params,hist)
        except (ValueError,struct.error,IndexError):failures.append(label)
        else:raise AssertionError((name,label,'incorrectly accepted'))
    try:m.account(b,vk,l+1,params,hist)
    except (ValueError,struct.error,IndexError):failures.append('wrong_geometry')
    else:raise AssertionError((name,'wrong_geometry accepted'))
    assert sum(a['codec_bytes'].values())==len(b)
    bad_total=sum(x['bytes'] for x in a['leaves'][1:])
    assert bad_total!=len(b),'omitted leaf passed accounting'
    rows.append(dict(case=name,bytes=len(b),leaves=len(a['leaves']),malformed_rejected=failures,omitted_leaf_rejected=True))
(P/'calibration.json').write_text(json.dumps(rows,indent=2)+'\n')
print('BYTE_ACCOUNTING_CALIBRATION_PASS',len(rows),'valid partitions;',len(rows)*7,'degraded controls refused')
