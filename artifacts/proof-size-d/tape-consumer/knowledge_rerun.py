"""Reconstruct only listed immutable pages, then replay their actual VM source."""
import base64, hashlib, json, os, subprocess, sys, tempfile, zlib
from pathlib import Path

def unfence(p):
    data=p.read_text();start=data.index('\n',data.index('```'))+1
    return data[start:data.rindex('```')]
def main():
    p=Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix='consumer-replay-',dir=p) as tmp:
        repo=Path(tmp)/'repo';target=repo/'artifacts/proof-size-d/tape-consumer'
        target.mkdir(parents=True)
        for name in ['vm_events.rs','replay.py']:
            (target/name).write_text(unfence(p/(name+'.md')))
        src=repo/'crates/mvm/src';src.mkdir(parents=True)
        for f in (p/'source').glob('*.rs.md'):(src/f.name[:-3]).write_text(unfence(f))
        guests=repo/'guests';guests.mkdir()
        for g in json.loads(unfence(p/'guest-images.json.md')):
            b=zlib.decompress(base64.b64decode(g['zlib_base64']))
            assert hashlib.sha256(b).hexdigest()==g['sha256']
            (guests/g['name']).write_bytes(b)
        rustc=os.environ.get('CONSUMER_RUSTC','/opt/cache/cargo/bin/rustc')
        argv=[sys.executable,str(target/'replay.py'),'--rustc',rustc]
        result=subprocess.run(argv,cwd=repo,text=True,check=True,capture_output=True)
        print(result.stdout,end='')
        print('KNOWLEDGE SOURCE REPLAY PASS; immutable fenced source and ELF images only')
if __name__=='__main__':main()
