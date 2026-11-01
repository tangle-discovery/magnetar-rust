#!/usr/bin/env python3
"""Execute the fenced bench sources in an isolated baseline worktree."""
from pathlib import Path
import argparse, hashlib, json, os, re, shutil, subprocess, tempfile

PREFIX=Path('pages/magnetar-rust-sandbox')
BASE='b8dc4a934c62acc9bc0d963743b202cfc35027ef'
FILES=['benches/ecout-field-ledger.rs','benches/ecout-field-ledger.py',
       'artifacts/proof-size-d/ecout-field-ledger/mounts/inputs/claims.json']
def unwrap(path):
    text=path.read_text();m=re.search(r'(?m)^(`{3,})([^\n]*)\n',text)
    assert m,path
    stop=text.index('\n'+m[1],m.end())
    return text[m.end():stop].encode()
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--repo',type=Path);args=ap.parse_args()
    receipt=json.loads(unwrap(PREFIX/'artifacts/proof-size-d/ecout-field-ledger/receipt.json.md'))
    scratch=Path(tempfile.mkdtemp(prefix='.magnetar-ecout-ledger-',dir=Path.cwd()))
    cached=Path.cwd()/'repo'
    source=args.repo.resolve() if args.repo else (cached if (cached/'.git').exists() else scratch/'repository')
    logs=[]
    def run(argv,expected=0,cwd=None):
        p=subprocess.run(list(map(str,argv)),cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        logs.append(dict(argv=list(map(str,argv)),exit=p.returncode,stdout=p.stdout.decode(errors='replace'),stderr=p.stderr.decode(errors='replace')))
        assert p.returncode==expected,logs[-1]
        return p.stdout.decode()
    work=scratch/'work'
    try:
        if not source.exists():
            run(['git','clone','https://github.com/tangle-discovery/magnetar-rust.git',source])
            run(['git','-C',source,'fetch','origin','+refs/disco/magnetar-rust-sandbox-20261101d/*:refs/disco/magnetar-rust-sandbox-20261101d/*'])
        run(['git','-C',source,'worktree','add','--detach',work,BASE])
        for f in FILES:
            payload=unwrap(PREFIX/(f+'.md'))
            if f.startswith('benches/'):
                assert hashlib.sha256(payload).hexdigest()==receipt['source_sha256'][f]
            target=work/f;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(payload)
        first=run(['python3','benches/ecout-field-ledger.py'],cwd=work)
        assert 'ECOUT_FIELD_LEDGER_EXTRACTION_PASS' in first and 'cryptographic_gate=OPEN' in first
        second=run(['python3','benches/ecout-field-ledger.py','--require-authentication'],expected=2,cwd=work)
        assert 'ECOUT_AUTHENTICATION_REQUIRED_REJECT' in second
        result=json.loads((work/'artifacts/proof-size-d/ecout-field-ledger/receipt.json').read_text())
        assert result['native_casecounts']==receipt['native_casecounts']
        assert result['summary']==receipt['summary']
        out=Path(os.environ.get('MAGNETAR_ECOUT_REPLAY_LOG','ecout-knowledge-replay.json'))
        out.write_text(json.dumps(dict(result='PASS extraction; REQUIRED authentication rejects',casecounts=result['native_casecounts'],fresh_receipt=result,commands=logs),indent=2)+'\n')
        print('KNOWLEDGE_ECOUT_NATIVE_PASS bits64 rows4326 regs43 G43 geometries9; required_authentication=REJECT; full_system=0/120')
    finally:
        if work.exists():subprocess.run(['git','-C',str(source),'worktree','remove','--force',str(work)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        shutil.rmtree(scratch,ignore_errors=True)
if __name__=='__main__':main()
