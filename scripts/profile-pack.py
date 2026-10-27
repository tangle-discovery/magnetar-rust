#!/usr/bin/env python3
"""Lossless, hashed raw-profile bundle for single-fenced Knowledge pages.

pack ROOT OUT --runs baseline instrumented quiet
unpack INDEX OUT
Unpack accepts raw JSON/base64 files or their single-fenced .md pages.
"""
import argparse
import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import shutil
import tarfile


def sha(b): return hashlib.sha256(b).hexdigest()


def page_bytes(p):
    p=Path(p)
    if not p.exists():p=Path(str(p)+'.md')
    b=p.read_bytes()
    if p.suffix=='.md':
        text=b.decode();assert text.count('```')==2, 'one fence required'
        return text.split('```',2)[1].split('\n',1)[1].rstrip('\n').encode()
    return b


def pack(root,out,runs):
    root=Path(root);out=Path(out);out.mkdir(parents=True,exist_ok=False)
    files={};aliases={};data={}
    for run in runs:
        assert (root/run/'profile/result.json').exists(), 'unfinished run '+run
        assert json.loads((root/run/'profile/result.json').read_text())['returncode']==0
        for p in sorted((root/run).rglob('*')):
            if not p.is_file() or 'bin' in p.relative_to(root/run).parts or p.name=='profile_trace':continue
            name=p.relative_to(root).as_posix();b=p.read_bytes();files[name]=sha(b)
            baseline=root/'baseline/proof.bin'
            if p.name=='proof.bin' and run!='baseline' and baseline.exists() and b==baseline.read_bytes():
                aliases[name]='baseline/proof.bin'
            else:data[name]=b
    manifest=dict(schema=1,files=files,aliases=aliases)
    data['artifact-manifest.json']=(json.dumps(manifest,indent=2)+'\n').encode()
    buf=io.BytesIO()
    with tarfile.open(fileobj=buf,mode='w') as tar:
        for name,b in data.items():
            t=tarfile.TarInfo(name);t.size=len(b);t.mode=0o644;t.mtime=0
            tar.addfile(t,io.BytesIO(b))
    archive=gzip.compress(buf.getvalue(),compresslevel=6,mtime=0)
    enc=base64.b64encode(archive);chunks=[]
    for i,start in enumerate(range(0,len(enc),256000)):
        b=enc[start:start+256000];name=f'part-{i:03d}.b64'
        (out/name).write_bytes(b)
        chunks.append(dict(file=name,sha256=sha(b),bytes=len(b)))
    index=dict(schema=1,archive_sha256=sha(archive),archive_bytes=len(archive),chunks=chunks,manifest=manifest)
    (out/'index.json').write_text(json.dumps(index,indent=2)+'\n')
    print('PACKED raw profile bundle',len(archive),'bytes',len(chunks),'parts',sha(archive))


def unpack(index_path,out):
    index_path=Path(index_path);out=Path(out)
    index=json.loads(page_bytes(index_path));encoded=[]
    for c in index['chunks']:
        b=page_bytes(index_path.parent/c['file']).strip()
        assert len(b)==c['bytes'] and sha(b)==c['sha256'], 'chunk hash'
        encoded.append(b)
    archive=base64.b64decode(b''.join(encoded),validate=True)
    assert len(archive)==index['archive_bytes'] and sha(archive)==index['archive_sha256'], 'archive hash'
    out.mkdir(parents=True,exist_ok=False)
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(archive)),mode='r:') as tar:
        seen=set()
        for m in tar.getmembers():
            target=(out/m.name).resolve()
            assert m.isreg() and target.is_relative_to(out.resolve()) and m.name not in seen, 'unsafe member'
            seen.add(m.name);target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(tar.extractfile(m).read())
    manifest=json.loads((out/'artifact-manifest.json').read_text())
    assert manifest==index['manifest']
    for dest,source in manifest['aliases'].items():
        assert dest in manifest['files'] and source in manifest['files']
        assert manifest['files'][dest]==manifest['files'][source]
        (out/dest).parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(out/source,out/dest)
    for name,digest in manifest['files'].items():assert sha((out/name).read_bytes())==digest,name
    print('VERIFIED raw profile bundle',len(manifest['files']),'files',index['archive_sha256'])


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='action',required=True)
    q=sub.add_parser('pack');q.add_argument('root');q.add_argument('out');q.add_argument('--runs',nargs='+',required=True)
    q=sub.add_parser('unpack');q.add_argument('index');q.add_argument('out')
    a=p.parse_args()
    if a.action=='pack':pack(a.root,a.out,a.runs)
    else:unpack(a.index,a.out)
