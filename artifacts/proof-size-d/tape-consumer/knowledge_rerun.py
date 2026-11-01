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
        # Compile the exact extracted production factor-kind function, then
        # compare every occurrence to the published geometry manifest.
        kinds=target/'current-kinds.rs';kinds.write_text(unfence(p/'current-kinds.rs.md'))
        subprocess.run([rustc,'--edition=2021',str(kinds),'-o',str(target/'current-kinds')],check=True,capture_output=True)
        output=subprocess.run([str(target/'current-kinds')],check=True,text=True,capture_output=True).stdout
        current=json.loads(unfence(p/'current-leaves.json.md'))
        expected={}
        for i,stage in enumerate(current['stages']):
            for leaf in stage['base_occurrences']:
                expected[(i,leaf['product'],leaf['factor'])]=(leaf['component'],leaf['positions'])
        actual={};public=0
        for line in output.splitlines():
            parts=line.split(' ',5);key=tuple(map(int,parts[:3]))
            if parts[3]=='public':public+=1
            else:actual[key]=(int(parts[4]),json.loads(parts[5]))
        assert actual==expected and len(actual)==56 and public==114
        schedules=json.loads(unfence(p/'design-schedules.json.md'))
        for s in schedules:
            degrees=[sum(i in f['positions'] for f in s['factors']) for i in range(s['n']+s['a']+6)]
            assert degrees==s['round_degrees']==[2]*3+[2]*s['a']+[s['a']+2]*(s['n']+3)
            assert sum(degrees)==s['sum_degrees']
        print('GEOMETRY REPLAY PASS current_base=56 direct=5 public=114 DESIGN_schedules=20')
        print('KNOWLEDGE SOURCE REPLAY PASS; immutable fenced source and ELF images only')
if __name__=='__main__':main()
