#!/usr/bin/env python3
"""Package immutable native evidence into bounded Knowledge code pages."""
import base64
import hashlib
import json
from pathlib import Path
import tarfile

HERE=Path(__file__).resolve().parent
STAGE=Path('/home/agent/knowledge-check')
PREFIX=Path('pages/magnetar-rust-sandbox/work/release-referee')

def page(path,text):
    p=STAGE/PREFIX/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text)
    return str(PREFIX/path)

def code(path,language,text): return page(path,'```'+language+'\n'+text.rstrip()+'\n```\n')

def main():
    artifact=HERE/'artifacts';artifact.mkdir(exist_ok=True)
    files=[p for p in (HERE/'corrective').rglob('*') if p.is_file() and p.name!='rustup-init.sh' and p!=HERE/'corrective/native/jail/verify']
    files += [HERE/n for n in ['corrective.py','assess_corrective.py','run.py','package_corrective.py']]
    files=sorted(files)
    archive=artifact/'native-evidence.tar.xz'
    with tarfile.open(archive,'w:xz',preset=6) as tf:
        for p in files: tf.add(p,arcname=str(p.relative_to(HERE)),recursive=False)
    raw=archive.read_bytes();digest=hashlib.sha256(raw).hexdigest();payload=base64.b64encode(raw).decode()
    chunks=[payload[i:i+120000] for i in range(0,len(payload),120000)]
    pages=[]
    for i,chunk in enumerate(chunks):
        d=dict(index=i,total=len(chunks),archive_sha256=digest,payload=chunk)
        text=json.dumps(d,separators=(',',':'))+'\n'
        (artifact/f'native-packet-{i:02}.json').write_text(text)
        pages.append(code(Path(f'artifacts/native-packet-{i:02}.json.md'),'json',text))
    index=dict(archive_sha256=digest,archive_bytes=len(raw),packet_pages=pages,
               files={str(p.relative_to(HERE)):dict(bytes=p.stat().st_size,sha256=hashlib.sha256(p.read_bytes()).hexdigest()) for p in files},
               omitted={'corrective/native/jail/verify':'native host binary; SHA256 in source.json; rebuild exact Cargo source',
                        'corrective/rustup-init.sh':'downloaded setup installer, not source of the proof system; setup logs retained'})
    text=json.dumps(index,indent=2)+'\n';(artifact/'index.json').write_text(text)
    pages.append(code(Path('artifacts/index.json.md'),'json',text))
    recheck='''#!/usr/bin/env python3
import base64,hashlib,io,json,pathlib,subprocess,sys,tarfile,tempfile
prefix=pathlib.Path("pages/magnetar-rust-sandbox/work/release-referee/artifacts")
def read(p,lang):
    return p.read_text().split("```"+lang+"\\n",1)[1].rsplit("```",1)[0]
parts=[json.loads(read(p,"json")) for p in sorted(prefix.glob("native-packet-*.json.md"))]
assert parts and len(parts)==parts[0]["total"]
assert [p["index"] for p in parts]==list(range(len(parts)))
raw=base64.b64decode("".join(p["payload"] for p in parts),validate=True)
assert all(p["archive_sha256"]==hashlib.sha256(raw).hexdigest() for p in parts)
index=json.loads(read(prefix/"index.json.md","json"))
assert hashlib.sha256(raw).hexdigest()==index["archive_sha256"]
with tempfile.TemporaryDirectory(dir=pathlib.Path.cwd()) as tmp:
    root=pathlib.Path(tmp)
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:xz") as tf:
        for member in tf:
            path=pathlib.PurePosixPath(member.name)
            assert member.isfile() and not path.is_absolute() and ".." not in path.parts
            dest=root/path;dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_bytes(tf.extractfile(member).read())
    for name,meta in index["files"].items():
        data=(root/name).read_bytes()
        assert len(data)==meta["bytes"] and hashlib.sha256(data).hexdigest()==meta["sha256"],name
    p=subprocess.run([sys.executable,str(root/"assess_corrective.py"),"--evidence",str(root/"corrective")],text=True,capture_output=True)
    print(p.stdout,end="");print(p.stderr,end="",file=sys.stderr)
    assert p.returncode==0,"packet native evidence assessor failed"
print("PUBLISHED_CORRECTIVE_PACKET_RECHECK_PASS")
'''
    (artifact/'recheck.py').write_text(recheck)
    pages.append(code(Path('artifacts/recheck.py.md'),'python',recheck))
    pages.append(code(Path('package_corrective.py.md'),'python',Path(__file__).read_text()))
    for name in ['source-binding.json','source.json','hardware.json','mounted-inputs.json','native-summary.json',
                 'assessment.log','calibration.log','cost-summary.json','build-driver.log','probes-driver.log',
                 'source-audit.md','skill-run-log.json']:
        p=HERE/'corrective'/name
        if p.exists() and name!='source-audit.md':
            pages.append(code(Path('corrective/'+name+'.md'),'json' if p.suffix=='.json' else 'text',p.read_text()))
    publication=HERE/'publication';manifest=[]
    for i,path in enumerate(pages):
        proposal='---FILE: '+path+'---\n'+(STAGE/path).read_text()+'---END FILE---\n'
        target=publication/f'evidence-{i:02}.txt';target.write_text(proposal)
        manifest.append(dict(file=str(target),path=path,bytes=len(proposal.encode())))
    (publication/'evidence-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(json.dumps(dict(files=len(files),archive_bytes=len(raw),packets=len(chunks),pages=len(pages))))

if __name__=='__main__': main()
