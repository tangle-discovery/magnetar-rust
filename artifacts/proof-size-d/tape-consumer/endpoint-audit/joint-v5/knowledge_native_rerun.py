"""Materialize the fenced bench and run its small native gate against frozen Git source.

Prerequisites: Git, Python3, the pinned Rust1.90.0 toolchain. An existing repository
may be supplied with MAGNETAR_ENDPOINT_SOURCE_REPO; otherwise fetch the public source.
No production implementation is modified. No scale benchmark or counter run occurs.
"""
from pathlib import Path
import os, subprocess, tempfile

HERE=Path(__file__).resolve().parent
PREFIX=HERE.parents[4]
def payload(path):
    text=path.read_text()
    return text.split('```',1)[1].split('\n',1)[1].rsplit('```',1)[0]
def main():
    with tempfile.TemporaryDirectory(prefix='endpoint-native-',dir=Path.cwd()) as d:
        repo=Path(d)/'repo'
        source=os.environ.get('MAGNETAR_ENDPOINT_SOURCE_REPO')
        if source:
            subprocess.run(['git','clone','--quiet','--shared','--no-checkout',source,str(repo)],check=True)
        else:
            subprocess.run(['git','init','--quiet',str(repo)],check=True)
            subprocess.run(['git','-C',str(repo),'fetch','--quiet','--depth=1','https://github.com/tangle-discovery/magnetar-rust','b776cd79b1ac8262c14a7247151e4d6a79e8a1b1'],check=True)
        target=repo/'artifacts/proof-size-d/tape-consumer/endpoint-audit/joint-v5'
        target.mkdir(parents=True)
        bench=repo/'benches/tape-publicio-endpoints.rs';bench.parent.mkdir()
        bench.write_text(payload(PREFIX/'benches/tape-publicio-endpoints.rs.md'))
        for name in ['run_bench.py','source-registry.rs']:
            (target/name).write_text(payload(HERE/(name+'.md')))
        p=subprocess.run(['python3',str(target/'run_bench.py')],cwd=repo,text=True,capture_output=True)
        if p.returncode: raise RuntimeError(p.stdout+p.stderr)
        assert 'BENCH ENDPOINT PASS joint-v5/b776' in p.stdout,p.stdout
        assert 'EXECUTABLE_CURRENT_ENDPOINT_PASS scope=actual-joint-v5-C3 checked=65 rejected=392' in (target/'d4-pcs-rejection.log').read_text()
        assert 'EXECUTABLE_TAPE128_PARTS_PASS byte64_len4_valid1=true padding69_to127_zero=true rejected=12' in (target/'native.jsonl').read_text()
        print('KNOWLEDGE NATIVE ENDPOINT PASS joint-v5/b776 current=130; virtual consumer DESIGN; security0/120')
if __name__=='__main__': main()
