#!/usr/bin/env python3
"""Independently conserve every archived native byte; rerun at Knowledge root.

This checks preserved execution evidence, not an extraction/security theorem.
Fresh cryptographic reproduction uses execute_native.py on the pinned source
and exact owner patch. No binary's self-reported security verdict is trusted.
"""
import base64
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import zlib

if not __debug__:
    raise SystemExit('assertions required; refuse python -O')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def page(path):
    text=Path(path).read_text()
    assert text.count('```')==2
    return text.split('\n',1)[1].rsplit('```',1)[0].rstrip('\n')


def outer(raw,report):
    assert raw[:8]==b'MAGP\x01\0\0\0'
    assert len(raw)==report['proof_bytes'] and sha(raw)==report['proof_sha256']
    names=['requested_cycles','VS','registers','RAM','tape','scan','state','shift','store','Shout','Mosaic']
    assert [s['name'] for s in report['sections']]==names
    pos,payloads=16,[]
    for s in report['sections']:
        n,=struct.unpack_from('<I',raw,pos); pos+=4
        assert n==s['bytes'] and pos==s['offset']
        part=raw[pos:pos+n]
        assert len(part)==n and sha(part)==s['sha256']
        payloads.append(part); pos+=n
    assert pos==len(raw) and 60+sum(len(p) for p in payloads)==len(raw)
    return payloads


def audit(files,name):
    get=lambda file: files[name+'/'+file]
    p=json.loads(get('receipt.json')); raw=get('proof.bin')
    assert p['status']=='SHOUT_DISPOSABLE_NATIVE_PASS'
    assert p['established_system_bits']==0 and p['total_pcs_arguments']==1
    assert p['pc_fetch_commitments_retained'] is True
    payloads=outer(raw,p)
    a=p['anatomy']; assert a['sections']==p['sections']
    assert a['proof_bytes']==len(raw) and a['proof_sha256']==sha(raw)
    assert a['framing_bytes']==60
    assert a['key_bytes']==len(get('vk.bin'))<=4096
    assert a['public_bytes']==len(get('public.json'))
    assert a['key_sha256']==sha(get('vk.bin')) and a['public_sha256']==sha(get('public.json'))
    assert p['seed_sha256']==sha(get('input.bin')) and p['program_sha256']==sha(get('program.elf'))
    assert p['executed_patch_sha256']==sha(get('executed.patch'))
    assert p['host_sha256']==sha(json.dumps(p['host'],sort_keys=True).encode())
    public=json.loads(get('public.json'))
    assert public['input']==get('input.bin').hex()
    pos=p['sections'][-1]['offset']; spans={}
    for s in a['mosaic_spans']:
        assert s['offset']==pos and type(s['bytes']) is int and s['bytes']>=0
        end=pos+s['bytes']; assert end<=len(raw) and sha(raw[pos:end])==s['sha256']
        assert s['name'] not in spans
        spans[s['name']]=s['bytes']; pos=end
    assert pos==len(raw) and sum(spans.values())==len(payloads[-1])
    assert spans['cm_G']==32 and spans['C3_PCS_version']==8
    assert spans['joint_version']==8 and spans['joint_folded_root']==32
    assert spans['joint_terminal_value']==32 and spans['terminal.w']==32
    assert spans['terminal.disclosed_bottom_oracle']>=32
    assert {c['name'] for c in a['codewords']}=={'G','ROM','RAM0','terminal'}
    for c in a['codewords']:
        rows=1<<(c['mu']+3); cols=1<<(c['nu']+int(c['level']!=0)); queries=min(149,rows)
        assert c['encoded_rows']==rows and c['columns_f128']==cols
        assert c['encoded_codeword_bytes']==rows*cols*16
        assert c['transmitted_rows']==queries and c['partial']==(queries<rows)
        assert c['transmitted_row_bytes']==queries*cols*16
        assert c['transmitted_path_bytes']==queries*(c['mu']+3)*32
        if c['name']=='terminal':
            row=spans[f"terminal.level{c['level']}.rows"]
            path=spans[f"terminal.level{c['level']}.paths"]
        else:
            row=sum(v for k,v in spans.items() if k.startswith(c['name']+'.top.row'))
            path=sum(v for k,v in spans.items() if k.startswith(c['name']+'.top.path'))
        assert row==c['transmitted_row_bytes'] and path==c['transmitted_path_bytes']
    outcomes={c['label']:c['exit'] for c in p['commands']}
    assert all(outcomes[x]==0 for x in ['preprocess','prove','honest','anatomy'])
    assert all(outcomes['reject-'+x]!=0 for x in ['proof','terminal','output','key','request'])
    for c in p['commands']:
        for key in ['elapsed_s','user_s','system_s','maxrss_KiB']:
            assert isinstance(c[key],(int,float)) and c[key]>=0
    return p,payloads


def verify_bundle(bundle):
    files={name:base64.b64decode(raw,validate=True) for name,raw in bundle['files'].items()}
    for name,item in bundle['files_manifest'].items():
        assert name in files and len(files[name])==item['bytes'] and sha(files[name])==item['sha256']
    assert set(files)==set(bundle['files_manifest'])
    reports={}
    for name in bundle['native_cases']:
        reports[name]=audit(files,name)
    for size in ['small','e16']:
        before,b=reports['native-baseline-'+size]
        after,a=reports['native-mem4-'+size]
        assert all(x==y for i,(x,y) in enumerate(zip(b,a)) if i not in [9,10])
        assert len(a[-1])==len(b[-1])
        assert after['proof_bytes']-before['proof_bytes']==len(a[9])-len(b[9])
        for file in ['vk.bin','public.json','input.bin','program.elf']:
            assert files['native-baseline-'+size+'/'+file]==files['native-mem4-'+size+'/'+file]
        assert before['anatomy']['codewords']==after['anatomy']['codewords']
        assert a[-1][:32]==b[-1][:32] # same EARLY common root
    for name,count in [('native-reviewed-small',994),('native-mem4-small',1132)]:
        c=json.loads(files[name+'/final-replay/certificate.json'])
        assert c['status']=='ALL_NATIVE_OWNER_FINAL_OCCURRENCES_REJECT'
        assert c['mutations']==count==len(c['outcomes']) and c['honest_exit']==0
        assert all(o['exit']!=0 for o in c['outcomes'])
        assert len({o['label'] for o in c['outcomes']})==count
        assert c['proof_sha256']==sha(files[name+'/proof.bin'])
    fixture=json.loads(files['native-mem4-ecall-rd0/public.json'])
    assert fixture['output']==bytes(range(8)).hex()
    cross=json.loads(files['native-cross-mode.json'])
    assert len(cross)==4 and all(row['exit']!=0 for row in cross)
    for name in ['delivery-selfcheck.log','mem4-selfcheck.log']:
        assert b'PASS=14 FAIL=0 SKIP=0' in files['logs/'+name]
    for name in ['current-shout-tests.log','mem4-shout-tests.log']:
        assert b'18 passed; 0 failed; 2 ignored' in files['logs/'+name]
    assert bundle['source_identity']['primary_unchanged'] is True
    assert bundle['source_identity']['reviewed_patch_sha256']=='fec1483ab6ff8135d2bbc30d2881c777ec89be17ec1a6e8bec6a685e1b0eacd0'
    return files,reports


def main():
    m=json.loads(page(sys.argv[1])); compressed=bytearray()
    for c in m['chunks']:
        raw=base64.b64decode(page(c['path']),validate=True)
        assert len(raw)==c['bytes'] and sha(raw)==c['sha256']; compressed.extend(raw)
    assert sha(compressed)==m['compressed_sha256']
    payload=zlib.decompress(compressed); assert sha(payload)==m['payload_sha256']
    bundle=json.loads(payload)
    files,reports=verify_bundle(bundle)
    # Canary controls attack the ruler as data, without executing an altered
    # prover: omitted raw artifact, missing native verdict, non-finite metric,
    # missing/incorrect codeword, removed byte section and skipped final check.
    def rewrite(b,name,data):
        b['files'][name]=base64.b64encode(data).decode()
        b['files_manifest'][name]=dict(bytes=len(data),sha256=sha(data))
    caught=0
    for axis in range(6):
        bad=copy.deepcopy(bundle)
        n='native-mem4-small/receipt.json'
        p=json.loads(files[n])
        if axis==0:
            bad['files'].pop('native-mem4-small/proof.bin')
        elif axis==1:
            p['commands']=[r for r in p['commands'] if r['label']!='honest']
        elif axis==2:
            p['commands'][0]['elapsed_s']=float('nan')
        elif axis==3:
            p['anatomy']['codewords'][0]['transmitted_row_bytes']-=1
        elif axis==4:
            p['sections'].pop(0)
        else:
            n='native-mem4-small/final-replay/certificate.json'
            p=json.loads(files[n]); p['outcomes'].pop()
        if axis!=0:
            rewrite(bad,n,json.dumps(p).encode())
        try:
            verify_bundle(bad)
        except (AssertionError,KeyError,ValueError,struct.error):
            caught+=1
        else:
            raise AssertionError('degraded evidence accepted: '+str(axis))
    print('SHOUT_NATIVE_ARCHIVE_PASS',len(reports),'native files',
        '628756->639990','1009832->1023982', '2126_TERMINAL_MUTATIONS_REJECT',
        str(caught)+'_DEGRADED_EVIDENCE_REJECT','ESTABLISHED_BITS_0')


if __name__=='__main__':
    main()
