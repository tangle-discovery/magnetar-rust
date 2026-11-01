#!/usr/bin/env python3
"""Replay all prior native gates, deferred-final audit and binary evidence."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

BASE = Path('pages/magnetar-rust-sandbox/artifacts/proof-size-d/shout')


def block(name):
    return (BASE/(name+'.md')).read_text().split('\n',1)[1].rsplit('```',1)[0]


def main():
    old = {'__name__':'shout_base_replay'}
    exec(compile(block('replay.py'),str(BASE/'replay.py.md'),'exec'),old)
    old['main']()
    root = Path(os.environ.get('MAGNETAR_REPLAY_REPO','repo')).resolve()
    if not root.is_dir():
        root=Path('.shout-d-replay').resolve()
    dest=root/'artifacts/proof-size-d/shout'
    native=json.loads(block('terminal-transcript-receipt.json'))
    source=block('terminal_transcript.rs').encode()
    assert hashlib.sha256(source).hexdigest()==native['hashes']['terminal_transcript.rs']
    (dest/'terminal_transcript.rs').write_bytes(source)
    trace=json.loads(block('terminal-transcript-source.json'))
    for name,record in trace.items():
        path=name.rsplit(':',1)[0]
        assert hashlib.sha256((root/path).read_bytes()).hexdigest()==record['sha256'],path
    target=Path(os.environ.get('CARGO_TARGET_DIR',root/'target')).resolve()/'release'
    env=dict(os.environ);env['RUSTC_WRAPPER']=''
    env['PATH']=env.get('PATH','')+':/opt/cache/cargo/bin:/home/agent/.cargo/bin'
    rustc=shutil.which('rustc',path=env['PATH'])
    cmd=[rustc,'--edition=2021','-C','opt-level=3','-C','panic=abort','-L','dependency='+str(target/'deps')]
    for name in ['mprove','mfield','mhash']:
        cmd+=['--extern',name+'='+str(target/('lib'+name+'.rlib'))]
    cmd += [str(dest/'terminal_transcript.rs'),'-o',str(dest/'terminal-transcript')]
    subprocess.run(cmd,cwd=root,env=env,check=True)
    output=subprocess.check_output([str(dest/'terminal-transcript')],cwd=root,env=env,text=True)
    assert 'SHOUT_FINALS_DEFERRED_BINDING_CONFIRMED unchanged_next_draw=true terminal_oracle_rejects=true' in output
    print(output,end='')
    decoder={'__name__':'shout_evidence_decoder'}
    exec(compile(block('verify_evidence.py'),str(BASE/'verify_evidence.py.md'),'exec'),decoder)
    decoder['main']()
    print('SHOUT_D_EXTENDED_REPLAY_PASS native_gates=6 deferred_final_audit=pass binary_evidence=pass security=0 target=120')


if __name__=='__main__':
    main()
