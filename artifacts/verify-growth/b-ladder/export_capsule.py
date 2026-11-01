#!/usr/bin/env python3
"""Lossless bounded-size Knowledge export of this worker's owned artifacts.

No authentication material lives under the owned artifact prefix. Archive
members are ordinary relative files; exact byte hashes are in the manifest.
"""
import argparse
import base64
import hashlib
import io
import json
import lzma
from pathlib import Path
import tarfile
import textwrap
from publish import HERE, page
from runtime_client import call

PREFIX='pages/magnetar-rust-sandbox/artifacts/verify-growth/b-ladder/portable-capsule-v1/'
STAGE=HERE.parents[2]/'target/knowledge-b-ladder-capsule-v1'


def block(path,content):
    return '---FILE: '+path+'---\n'+content+'---END FILE---\n'


def fence(data,lang,encoding='utf-8'):
    return ('---\nkind: evidence\nfile_encoding: '+encoding+'\nfile_sha256: '+
            hashlib.sha256(data).hexdigest()+'\nfile_bytes: '+str(len(data))+
            '\n---\n```'+lang+'\n'+data.decode()+'\n```\n')


def prepare():
    STAGE.mkdir(parents=True,exist_ok=False)
    files=[p for p in sorted(HERE.rglob('*')) if p.is_file() and
           '__pycache__' not in p.parts and '.private' not in p.name]
    entries=[];buf=io.BytesIO();source_blocks=[]
    with tarfile.open(fileobj=buf,mode='w',format=tarfile.PAX_FORMAT) as tar:
        for p in files:
            rel=p.relative_to(HERE).as_posix();data=p.read_bytes()
            entries.append({'path':rel,'sha256':hashlib.sha256(data).hexdigest(),
                            'bytes':len(data),'executable':bool(p.stat().st_mode&0o111)})
            info=tarfile.TarInfo(rel);info.size=len(data);info.mode=p.stat().st_mode&0o777
            info.mtime=0;info.uid=0;info.gid=0
            tar.addfile(info,io.BytesIO(data))
            if p.suffix in ['.py','.rs','.c']:
                _,content=page(p)
                source_blocks.append(block(PREFIX+'source/'+rel+'.md',content))
    archive=lzma.compress(buf.getvalue(),preset=6)
    (STAGE/'artifacts.tar.xz').write_bytes(archive)
    parts=[];chunk_blocks=[]
    for i,off in enumerate(range(0,len(archive),196608)):
        raw=archive[off:off+196608];name=f'part-{i:03d}.bin'
        (STAGE/name).write_bytes(raw)
        parts.append({'name':name,'page':PREFIX+name+'.md','sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)})
        encoded=('\n'.join(textwrap.wrap(base64.b64encode(raw).decode(),100))+'\n').encode()
        content=('---\nkind: evidence\nfile_encoding: base64\nfile_sha256: '+hashlib.sha256(raw).hexdigest()+
                 '\nfile_bytes: '+str(len(raw))+'\n---\n```base64\n'+encoded.decode()+'```\n')
        chunk_blocks.append(block(PREFIX+name+'.md',content))
    manifest={'format':'concatenate ordered base64-decoded parts -> artifacts.tar.xz; lzma then tar',
              'archive_sha256':hashlib.sha256(archive).hexdigest(),'archive_bytes':len(archive),
              'source_commit':'f1b9fcf3122136e84f94ad21f80607b042316412',
              'parts':parts,'files':entries,
              'security':'contains only owned research files, not environment/auth/profile-home files',
              'scope':'partial e12/e14 evidence; full e20 proof remains external and absent'}
    mb=(json.dumps(manifest,indent=2)+'\n').encode()
    (STAGE/'manifest.json').write_bytes(mb)
    groups=[];group=[];size=0
    for b in [block(PREFIX+'manifest.json.md',fence(mb,'json')),*source_blocks,*chunk_blocks]:
        if group and size+len(b.encode())>580000:
            groups.append(group);group=[];size=0
        group.append(b);size+=len(b.encode())
    if group:groups.append(group)
    for i,g in enumerate(groups):(STAGE/f'proposal-{i:02d}.json').write_text(json.dumps({'proposal':'\n'.join(g)}))
    summary={'batches':len(groups),'archive_bytes':len(archive),'parts':len(parts),'files':len(entries),
             'manifest_sha256':hashlib.sha256(mb).hexdigest(),
             'batch_bytes':[sum(len(b.encode()) for b in g) for g in groups]}
    (HERE/'capsule-export-registration.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(json.dumps(summary),flush=True)


def publish():
    for p in sorted(STAGE.glob('proposal-*.json')):
        receipt=HERE/(p.stem+'-capsule-receipt.json')
        if receipt.exists():continue
        args=json.loads(p.read_text())
        try:result=call('knowledge_record',args)
        except Exception as e:
            (HERE/(p.stem+'-capsule-error.txt')).write_text(type(e).__name__+': '+str(e)+'\n')
            print('CAPSULE_TRANSPORT_ERROR',p.name,type(e).__name__,str(e),flush=True)
            break
        receipt.write_text(json.dumps(result,indent=2)+'\n')
        print('CAPSULE_REPLY',p.name,json.dumps(result),flush=True)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--prepare',action='store_true');ap.add_argument('--publish',action='store_true')
    args=ap.parse_args()
    if args.prepare:prepare()
    if args.publish:publish()
