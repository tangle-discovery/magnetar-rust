#!/usr/bin/env python3
"""Rebuild the exact receipt dataset and independently parse native wait4 logs.

Accepts raw artifacts or single-fenced Knowledge code pages. Never proves.
The retained base binary packet is needed when native base files are absent.
"""
import argparse,base64,gzip,hashlib,io,json,re,shutil,tarfile,tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent

def read(path):
    if not path.exists():path=Path(str(path)+'.md')
    data=path.read_bytes()
    if data.startswith(b'```'):
        lines=data.splitlines();assert lines[-1]==b'```'
        data=b'\n'.join(lines[1:-1])+b'\n'
    return data

def digest(data):return hashlib.sha256(data).hexdigest()

def module(name,path):
    ns={'__name__':name,'__file__':str(path)}
    exec(compile(read(path),str(path),'exec'),ns)
    return ns

def raw_check(files,rows):
    checked=0
    for row in rows:
        k=row['k']
        cases=[('verify-warmup',row['honest']['warmup'],0)]
        cases += [(f'verify-trial-{i}',t,0) for i,t in enumerate(row['honest']['trials'],1)]
        for label,neg in row['rejection'].items():
            cases.append((label+'-warmup',neg['warmup'],1))
            cases += [(label+f'-trial-{i}',t,1) for i,t in enumerate(neg['trials'],1)]
        for name,t,ec in cases:
            text=files[f'e{k}/{name}.log']['content']
            assert 'LANDLOCK_PROGRAM_READ_DENIED' in text
            assert ('ms ACCEPT' if ec==0 else 'magnetar-verify: REJECT') in text
            m=re.search(r'NATIVE_WAIT4 wall_ns=(\d+) user_s=([0-9.]+) system_s=([0-9.]+) rss_kib=(\d+)',text)
            assert m and t['exit']==ec
            assert t['wall_s']==int(m[1])/1e9 and t['user_s']==float(m[2]) and t['system_s']==float(m[3]) and t['rss_kib']==int(m[4])
            checked+=1
        repeated=files[f'e{k}/verify-core-warm.log']['content']
        assert 'LANDLOCK_PROGRAM_READ_DENIED' in repeated
        assert len(re.findall(r'\[verify-warm\] run \d/4 [0-9.]+ ms ACCEPT',repeated))==4
        checked+=1
    assert checked==105
    return checked

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--base-dir',type=Path,default=HERE.parent);a=ap.parse_args()
    manifest=json.loads(read(HERE/'packet-manifest.json'))
    encoded=read(HERE/'final-evidence.json.gz.b64')
    assert digest(encoded)==manifest['final_evidence_encoded_sha256']
    data=gzip.decompress(base64.b64decode(encoded,validate=False))
    assert digest(data)==manifest['final_evidence_sha256']
    packet=json.loads(data);files=packet['files']
    rows=[json.loads(files[f'e{k}/receipt.json']['content']) for k in [12,14,16,18,20]]
    checked=raw_check(files,rows)
    corrupted=json.loads(data)
    del corrupted['files']['e12/verify-trial-1.log']
    try:raw_check(corrupted['files'],rows)
    except KeyError:pass
    else:raise AssertionError('missing raw log credited')
    with tempfile.TemporaryDirectory(prefix='.ladder-recheck-',dir=Path.cwd()) as tmp:
        out=Path(tmp)
        if (a.base_dir/'frozen-bin/magnetar-prove').is_file():
            shutil.copytree(a.base_dir/'frozen-bin',out/'frozen-bin')
            for k in [12,14,16,18]:
                (out/f'e{k}').mkdir()
                for n in ['proof.bin','vk.bin','guest.elf']:
                    shutil.copy2(a.base_dir/f'e{k}'/n,out/f'e{k}'/n)
        else:
            restore=module('restore',HERE/'snapshot-restore_binaries.py')
            outer=json.loads(read(a.base_dir/'encoded/manifest.json'))
            parts=[]
            for item in outer['chunks']:
                part=read(a.base_dir/'encoded'/item['path']);assert digest(part)==item['sha256'];parts.append(part.strip())
            archive=base64.b64decode(b''.join(parts),validate=True);assert digest(archive)==outer['archive_sha256']
            with tarfile.open(fileobj=io.BytesIO(gzip.decompress(archive))) as t:
                m=json.load(t.extractfile('manifest.json'))
                for item in m['files']:
                    path=Path(item['path']);assert not path.is_absolute() and '..' not in path.parts
                    content=t.extractfile('objects/'+item.get('base_sha256',item['sha256'])).read()
                    if 'patch' in item:
                        content=bytearray(content)
                        for index,value in item['patch']:content[index]=value
                        content=bytes(content)
                    assert digest(content)==item['sha256'];dest=out/path;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(content)
        parts=[]
        for item in manifest['chunks']:
            part=read(HERE/item['name']);assert digest(part)==item['sha256'];parts.append(part.strip())
        archive=base64.b64decode(b''.join(parts),validate=True);assert digest(archive)==manifest['archive_sha256']
        with tarfile.open(fileobj=io.BytesIO(gzip.decompress(archive))) as t:
            for member in t.getmembers():
                path=Path(member.name);assert not path.is_absolute() and '..' not in path.parts and member.isfile()
                dest=out/path;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(t.extractfile(member).read())
        assert digest((out/'e20/proof.bin').read_bytes())==manifest['e20_proof_sha256']
        for name,item in files.items():
            dest=out/name;dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_bytes(item['content'].encode() if item['encoding']=='utf8' else base64.b64decode(item['content']))
        for k in [12,14,16,18,20]:
            d=out/f'e{k}';(d/'verify-inputs').mkdir(exist_ok=True);shutil.copy2(d/'proof.bin',d/'verify-inputs/proof.bin')
        checker=module('receipt_checker',HERE/'snapshot-check.py')
        checker['calibrate'](out);result=checker['assess'](out)
        assert result['completed']==5 and result['status']=='COMPLETE' and result['target_pass'] is True
        print(f'CURRENT_LADDER_REPLAY_PASS honest=5 rejection=20 native_logs={checked} degraded_receipts=15 missing_raw_log=REJECT wall_growth={result["verifier_wall_growth"]:.9f}')

if __name__=='__main__':main()
