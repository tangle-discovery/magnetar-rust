#!/usr/bin/env python3
"""Stage complete fenced file pages and a lossless multipart binary capsule."""
import base64,hashlib,io,json,lzma,pathlib,re,tarfile
ROOT=pathlib.Path(__file__).resolve().parents[4]
OUT=ROOT/'artifacts/prover-rate/b/virtual'
STAGE=ROOT.parent/'knowledge-virtual'
PREFIX='pages/magnetar-rust-sandbox/'
STAGE.mkdir(exist_ok=True)
def digest(b):return hashlib.sha256(b).hexdigest()
def page(path,data,lang='text'):
    # One outer fence, even when the file itself contains Markdown fences.
    text=data.decode('utf-8')
    runs=re.findall(r'`+',text);fence='`'*max(3,1+max(map(len,runs),default=0))
    body=f'---\nkind: evidence\nsource_bytes: {len(data)}\nsource_sha256: {digest(data)}\n---\n\n'+fence+lang+'\n'+text
    if not body.endswith('\n'):body+='\n'
    body+=fence+'\n'
    return f'---FILE: {path}---\n'+body+'---END FILE---\n'

def main():
    blocks=[];manifest={};binary=[]
    for p in sorted(OUT.rglob('*')):
        if not p.is_file()or'__pycache__'in p.parts:continue
        rel=p.relative_to(ROOT).as_posix();data=p.read_bytes();manifest[rel]={'bytes':len(data),'sha256':digest(data)}
        if p.suffix=='.bin':binary.append((rel,data));continue
        try:data.decode('utf-8')
        except UnicodeDecodeError:binary.append((rel,data));continue
        lang={'.rs':'rust','.py':'python','.json':'json','.patch':'diff','.sh':'bash'}.get(p.suffix,'text')
        blocks.append(page(PREFIX+rel+'.md',data,lang))
    # Exact failed/honest/modified proof bytes, keys and seeds; no executables.
    raw=io.BytesIO()
    with tarfile.open(fileobj=raw,mode='w')as archive:
        for name,data in binary:
            info=tarfile.TarInfo(name);info.size=len(data);info.mtime=0;archive.addfile(info,io.BytesIO(data))
    packed=lzma.compress(raw.getvalue(),format=lzma.FORMAT_XZ,preset=6)
    pieces=[]
    for n,start in enumerate(range(0,len(packed),128*1024)):
        data=base64.b64encode(packed[start:start+128*1024])+b'\n'
        rel=f'artifacts/prover-rate/b/virtual/native-capsule/part-{n:03}.b64'
        pieces.append({'path':rel,'sha256':digest(data)})
        blocks.append(page(PREFIX+rel+'.md',data,'text'))
    cap={'encoding':'concatenated base64-decoded XZ chunks, then tar','sha256':digest(packed),
         'bytes':len(packed),'parts':pieces,'files':{name:manifest[name]for name,_ in binary}}
    blocks.append(page(PREFIX+'artifacts/prover-rate/b/virtual/native-capsule/manifest.json.md',json.dumps(cap,indent=2).encode()+b'\n','json'))
    blocks.append(page(PREFIX+'artifacts/prover-rate/b/virtual/publication-manifest.json.md',json.dumps(manifest,indent=2).encode()+b'\n','json'))
    # Keep tool payloads small enough to transport reliably; each file is whole.
    batches=[];batch=''
    for block in blocks:
        if batch and len(batch.encode())+len(block.encode())>600000:batches.append(batch);batch=''
        batch+=block
    if batch:batches.append(batch)
    for i,b in enumerate(batches):(STAGE/f'proposal-{i:03}.txt').write_text(b)
    summary={'pages':len(blocks),'batches':len(batches),'binary_capsule_bytes':len(packed),
             'batch_sha256':[digest(b.encode())for b in batches]}
    (STAGE/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(json.dumps(summary,sort_keys=True))
if __name__=='__main__':main()
