#!/usr/bin/env python3
"""Knowledge-only byte remeasurement with real frozen-verifier controls.

Run from a materialized Knowledge store root on Linux x86_64. No repository,
compiler, program access by the verifier, or duplicate e20 prove is needed.
"""
import base64
import gzip
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

BASE=Path('pages/magnetar-rust-sandbox/artifacts/proof-size-d/bytes')

def page(name):
    s=(BASE/(name+'.md')).read_text()
    return s.split('\n```',1)[1].split('\n',1)[1].rsplit('\n```',1)[0]

def binary(name):
    return gzip.decompress(base64.b64decode(page(name)))

def data(name):
    return json.loads(page(name))

def sha(b):
    return hashlib.sha256(b).hexdigest()

def namespace(terminal):
    ns={'__name__':'account_module'}
    exec(compile(page('account.py'),'account.py','exec'),ns)
    if terminal:
        adapter={'__name__':'terminal_adapter'}
        exec(compile(page('continuation/account_terminal.py'),'account_terminal.py','exec'),adapter)
        adapter['install'](ns)
    return ns

rows=[]
degraded=0
for name,l,hist,terminal,params_name in [
    ('current-4096',20,False,False,'params.jsonl'),
    ('current-16384',20,False,False,'params.jsonl'),
    ('occupied-4096',25,False,False,'params.jsonl'),
    ('occupied-16384',27,False,False,'params.jsonl'),
    ('historical-25b',34,True,False,'params.jsonl'),
    ('continuation/e20',33,False,False,'params.jsonl'),
    ('continuation/before-binding',20,False,False,'params.jsonl'),
    ('continuation/current-binding',20,False,True,'continuation/current-params.jsonl')]:
    ns=namespace(terminal)
    params={str(x['n']):x for x in map(json.loads,page(params_name).splitlines())}
    b=binary(name+'/proof.bin');vk=binary(name+'/vk.bin')
    result=ns['account'](b,vk,l,params,hist)
    assert result==data(name+'/anatomy.json'),name
    assert len(b)==sum(result['codec_bytes'].values())
    assert len(b)==sum(x['bytes'] for x in result['sections'])+result['framing_bytes']
    for bad in [b'',b[:-1],b+b'\0',b'FAIL'+b[4:],b[:16]+struct.pack('<I',0xffffffff)+b[20:]]:
        try:
            ns['account'](bad,vk,l,params,hist)
        except (ValueError,struct.error,IndexError):
            degraded+=1
        else:
            raise AssertionError('degraded proof parsed: '+name)
    try:
        ns['account'](b,vk,l+1,params,hist)
    except (ValueError,struct.error,IndexError):
        degraded+=1
    else:
        raise AssertionError('wrong geometry parsed: '+name)
    assert sum(x['bytes'] for x in result['leaves'][1:])!=len(b)
    degraded+=1
    rows.append({'case':name,'bytes':len(b),'Mosaic':result['sections'][-1]['bytes']})

e=data('continuation/e20/anatomy.json')
receipt=data('continuation/e20/receipt.json')
freeze=data('continuation/e20/original-freeze.json')
meta=data('continuation/e20/original-native-meta.json')
for f in ['proof.bin','public.json','vk.bin']:
    content=page('continuation/e20/'+f).encode() if f.endswith('.json') else binary('continuation/e20/'+f)
    assert sha(content)==receipt['files'][f]['sha256']
assert receipt['source']==freeze['source_commit']==meta['source']
assert freeze['crates_tree']=='5d8a9daad3a4860177f9655170b4601b4c5e56e9'
for f,item in [('guest.elf',meta['inputs'][0]),('seed32.bin',meta['inputs'][1])]:
    assert sha(binary('continuation/e20/'+f))==item['sha256']
assert binary('continuation/e20/guest.elf')==binary('historical-25b/source/guests/scale/bin/fibonacci-scale.e20.elf')
assert binary('continuation/e20/seed32.bin').hex()=='cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2'
assert e['requested_cycles']==e['padded_micro_rows']==1048576
assert e['retired_rv64i']==receipt['trace']['retired_rv64i']==732652
assert receipt['trace']['halted_rows']==315924
assert receipt['trace']['active_micro_rows']+receipt['trace']['halted_rows']==1048576
assert len(binary('continuation/e20/seed32.bin'))==32
for n in ['crates/mpcs/src/params.rs','crates/mpcs/src/evalarg.rs','crates/mprove/src/wire.rs',
          'crates/mprove/src/memwire256.rs','crates/mprove/src/memwire_stages256.rs']:
    assert sha(page('continuation/e20-source/'+n).encode())==freeze['source_files'][n]

comparison=data('continuation/comparison.json')
hist=data('historical-25b/anatomy.json')
assert comparison['historical_to_inherited_delta']==e['total_bytes']-hist['total_bytes']==-51472
assert sum(comparison['historical_to_inherited_sections_delta'].values())==-51472
assert comparison['inherited_excess_bytes']==e['total_bytes']-599*1024==291956
before=data('continuation/before-binding/anatomy.json')
after=data('continuation/current-binding/anatomy.json')
assert before['total_bytes']==457236 and after['total_bytes']==460020
assert comparison['matched_small_delta_bytes']==after['total_bytes']-before['total_bytes']==2784
assert sum(comparison['matched_small_sections_delta'].values())==2784
for f in ['input.bin','public.json']:
    if f.endswith('.bin'):
        assert binary('continuation/before-binding/'+f)==binary('continuation/current-binding/'+f)
    else:
        assert page('continuation/before-binding/'+f)==page('continuation/current-binding/'+f)
for k in ['requested_cycles','padded_micro_rows','retired_rv64i']:
    assert before[k]==after[k]
assert before['requested_cycles']==8192 and before['retired_rv64i']==108
assert before['padded_micro_rows']==128
assert sum(x['bytes'] for x in after['leaves'] if 'disclosed_terminal_oracle' in x['label'])==4160
assert all(x['matched'] for x in data('continuation/checks.json'))

native_controls=0
with tempfile.TemporaryDirectory(prefix='magnetar-byte-rerun-') as tmp:
    tmp=Path(tmp)
    for name,verifier_name,expected_sha in [
        ('continuation/e20','continuation/e20/frozen-verify',freeze['frozen_binaries']['magnetar-verify']),
        ('continuation/current-binding','continuation/current-verify',comparison['current_verify_sha256'])]:
        verifier=binary(verifier_name)
        assert sha(verifier)==expected_sha
        exe=tmp/('verify-'+str(native_controls));exe.write_bytes(verifier);exe.chmod(0o755)
        dest=tmp/('inputs-'+str(native_controls));dest.mkdir()
        for f in ['proof.bin','vk.bin']:
            (dest/f).write_bytes(binary(name+'/'+f))
        (dest/'public.json').write_text(page(name+'/public.json'))
        cycles=1048576 if name.endswith('e20') else 8192
        argv=[str(exe),'--vk','vk.bin','--cycles',str(cycles),'--proof','proof.bin','--public','public.json']
        def verify(cmd,expected):
            result=subprocess.run(cmd,cwd=dest,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
            assert result.returncode==expected,(cmd,result.returncode,result.stdout.decode())
        verify(argv,0);native_controls+=1
        if name.endswith('e20'):
            bad=bytearray((dest/'proof.bin').read_bytes());bad[len(bad)//2]^=1
            (dest/'modified.bin').write_bytes(bad)
            cmd=argv.copy();cmd[6]='modified.bin';verify(cmd,1);native_controls+=1
            pub=json.loads((dest/'public.json').read_text());pub['output']='00'+pub['output'][2:]
            (dest/'wrong-output.json').write_text(json.dumps(pub))
            cmd=argv.copy();cmd[8]='wrong-output.json';verify(cmd,1);native_controls+=1
            cmd=argv.copy();cmd[4]='1048575';verify(cmd,1);native_controls+=1
            (dest/'wrong-vk.bin').write_bytes(binary('continuation/e20/wrong-program-vk.bin'))
            cmd=argv.copy();cmd[2]='wrong-vk.bin';verify(cmd,1);native_controls+=1
        else:
            (dest/'modified.bin').write_bytes(binary(name+'/modified.bin'))
            cmd=argv.copy();cmd[6]='modified.bin';verify(cmd,1);native_controls+=1

print('SOURCE_BOUND_BYTES_PASS cases='+str(len(rows))+' degraded='+str(degraded)+' native_controls='+str(native_controls))
print(json.dumps(rows,sort_keys=True))
print('inherited_e20=905332 Mosaic=566152 excess_over_599KiB=291956; matched_terminal_repair_cost=2784')
print('Established full-system security 0; target120; no codec gain; repaired-source e20 UNKNOWN')
