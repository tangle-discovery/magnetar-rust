#!/usr/bin/env python3
"""Reconstruct fenced evidence bundle from Knowledge pages and recheck native CLIs.
Run from Knowledge store root: python3 <extracted replay.py> --repo /path/to/repo.
The repository must already be present with the frozen protocol source and binaries.
"""
import argparse,base64,hashlib,importlib.util,io,json,pathlib,re,shutil,subprocess,sys,tarfile,tempfile
P='pages/magnetar-rust-sandbox/artifacts/verify-growth/ladder/'
def fenced(p):
    s=pathlib.Path(p).read_text();m=re.search(r'^```[^\n]*\n(.*?)^```\s*$',s,re.M|re.S)
    if not m:raise ValueError('missing fenced file '+str(p))
    return m.group(1)
def load_module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

def main():
    a=argparse.ArgumentParser();a.add_argument('--repo',type=pathlib.Path,required=True);a.add_argument('--store',type=pathlib.Path,default=pathlib.Path('.'));a.add_argument('--reprove',action='store_true');v=a.parse_args()
    repo=v.repo.resolve();store=v.store.resolve();index=json.loads(fenced(store/P/'bundle-index.json.md'))
    raw=base64.b64decode(''.join(fenced(store/c['page']).strip() for c in index['chunks']))
    assert hashlib.sha256(raw).hexdigest()==index['archive_sha256']
    scratch=pathlib.Path(tempfile.mkdtemp(prefix='ladder-replay-',dir=repo/'benches'))
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz') as archive:
        for m in archive.getmembers():
            target=(scratch/m.name).resolve()
            assert target.is_relative_to(scratch) and not m.issym() and not m.islnk()
        archive.extractall(scratch,filter='data')
    artifacts=scratch/'benches/verify-growth/ladder'
    for path,want in json.loads((artifacts/'source-files.json').read_text()).items():
        assert hashlib.sha256((repo/path).read_bytes()).hexdigest()==want,'source mismatch '+path
    for path,want in json.loads((artifacts/'binary-files.json').read_text()).items():
        assert hashlib.sha256((repo/path).read_bytes()).hexdigest()==want,'binary mismatch '+path
    scripts=scratch/'scripts/verify-growth/ladder';sys.path.insert(0,str(scripts))
    audit=load_module('ladder_audit',scripts/'audit.py');audit.R=repo;audit.B=repo/'target/release';audit.O=artifacts
    # All mutations and logs are in scratch. Original artifacts remain intact.
    for k in [12,14,20]:
        if v.reprove:audit.prove(k)
        audit.probes(k)
    for n in range(3):
        for k in [12,20,14]:
            assert audit.verify(k,name=f'final-cold-{n}')['exit']==0
    for k in [12,14,20]:assert audit.verify(k,name='final-warm',warm=4)['exit']==0
    assessor=load_module('ladder_assessor',scripts/'assess.py');assessor.R=repo;assessor.O=artifacts
    assessor.calibrate();assessor.assess()
    print('REPLAY COMPLETE',scratch)
if __name__=='__main__':main()
