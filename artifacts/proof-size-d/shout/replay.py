#!/usr/bin/env python3
"""Replay from Knowledge root; source files are extracted from their pages.

Use MAGNETAR_REPLAY_REPO to point at an existing checkout. Otherwise ./repo is
used, or a fresh clone at the recorded source commit is made in .shout-d-replay.
Requires git and Rust 1.91.1 (or a compatible toolchain), with no Cargo network.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

PREFIX = Path('pages/magnetar-rust-sandbox/artifacts/proof-size-d/shout')


def extract(name):
    text = (PREFIX / (name + '.md')).read_text()
    return text.split('\n', 1)[1].rsplit('```', 1)[0]


def main():
    prior = json.loads(extract('receipt.json'))
    repo = Path(os.environ.get('MAGNETAR_REPLAY_REPO', 'repo')).resolve()
    if not repo.is_dir():
        repo = Path('.shout-d-replay').resolve()
        subprocess.run(['git', 'clone', 'https://github.com/tangle-discovery/magnetar-rust', str(repo)], check=True)
        subprocess.run(['git', '-C', str(repo), 'checkout', '--detach', prior['source_commit']], check=True)
    for name, expected in prior['production_sources'].items():
        assert hashlib.sha256((repo/name).read_bytes()).hexdigest() == expected, name
    dest = repo/'artifacts/proof-size-d/shout'
    dest.mkdir(parents=True, exist_ok=True)
    for name in ['contract.rs', 'endpoint_bridge.rs', 'run.py']:
        data = extract(name).encode()
        assert hashlib.sha256(data).hexdigest() == prior['files'][name], name
        (dest/name).write_bytes(data)
    env = dict(os.environ)
    env['RUSTC_WRAPPER'] = ''
    env['PATH'] = env.get('PATH', '') + ':/opt/cache/cargo/bin:/home/agent/.cargo/bin'
    assert shutil.which('cargo', path=env['PATH']), 'Cargo required; see toolchain receipt'
    out = Path(tempfile.mkdtemp(prefix='replay-', dir=dest))
    cmds = [
        ['cargo','build','--release','--offline','--locked'],
        ['cargo','test','--release','--offline','--locked','-p','mprove','shout_j','--','--nocapture'],
        ['cargo','test','--release','--offline','--locked','-p','mhash','field256_','--','--nocapture'],
        ['python3',str(dest/'run.py')],
        ['bash','scripts/selfcheck.sh'],
        ['python3','scripts/check-current-binding.py','--out',str(out/'binding'),
         '--seed','00'*32],
    ]
    receipt=[]
    for i, cmd in enumerate(cmds):
        proc=subprocess.run(cmd, cwd=repo, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (out/f'{i}.log').write_bytes(proc.stdout)
        receipt.append({'argv':cmd,'exit':proc.returncode})
        assert proc.returncode == 0, (cmd, proc.stdout.decode(errors='replace')[-4000:])
        print(f'REPLAY_GATE {i} PASS')
    selfcheck=(out/'4.log').read_text()
    assert 'PASS=14 FAIL=0 SKIP=0' in selfcheck
    assert 'NATIVE_CURRENT_BINDING_PASS' in (out/'5.log').read_text()
    assert 'SHOUT_D_RECEIPT_PASS' in (out/'3.log').read_text()
    assert 'SPLIT_WITNESS_REJECTED_BY_COMMON_COMMITMENT' in (out/'1.log').read_text()
    (out/'commands.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print('SHOUT_D_REPLAY_PASS: exact-one, common PCS, endpoint bridge, native gates; full security remains 0 target120')


if __name__=='__main__':
    main()
