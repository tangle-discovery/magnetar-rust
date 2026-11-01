#!/usr/bin/env python3
"""Independently recheck the settled Shout packet; generate no guest proof."""
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[4]
DEST = Path(__file__).resolve().parent
REF = '8328e5c'
SOURCE = '9ae353e8533750b25b90aa8f8f9d8060de1a8ebc'
NAMES = ['budget', 'VS', 'registers', 'RAM', 'tape', 'scan', 'state', 'shift', 'store', 'Shout', 'Mosaic']


def sha(data):
    return hashlib.sha256(data).hexdigest()


def outer(data):
    if data[:4] != b'MAGP' or len(data) < 16:
        raise ValueError('bad header')
    cursor, result = 16, {}
    for name in NAMES:
        if cursor + 4 > len(data):
            raise ValueError('missing section length')
        size = int.from_bytes(data[cursor:cursor+4], 'little')
        start = cursor + 4
        end = start + size
        if end > len(data):
            raise ValueError('section exceeds proof')
        result[name] = dict(offset=start, bytes=size, end=end)
        cursor = end
    if cursor != len(data):
        raise ValueError('trailing bytes')
    assert sum(s['bytes'] for s in result.values()) + 60 == len(data)
    return result


def run(argv, cwd, env, log, expected=0):
    p = subprocess.run(argv, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (DEST/log).write_bytes(p.stdout)
    if expected == 0:
        assert p.returncode == 0, (argv, p.returncode, p.stdout[-1500:])
    else:
        assert p.returncode != 0, ('unexpected acceptance', argv)
    return dict(argv=[str(a) for a in argv], cwd=str(cwd), exit=p.returncode, log=log, log_sha256=sha(p.stdout))


def main():
    git = lambda *a: subprocess.check_output(['git', '-C', str(ROOT), *a])
    full = git('rev-parse', REF).decode().strip()
    changed = git('diff-tree', '--no-commit-id', '--name-only', '-r', SOURCE).decode().splitlines()
    assert set(changed) == {'crates/mprove/src/shout_stage.rs', 'crates/mprove/src/shout_j_tests.rs'}
    paths = ['Cargo.toml', 'Cargo.lock', 'magnetar.json', '.cargo', 'crates', 'vendor',
             'guests/tools/normalize', 'artifacts/proof-size/shout-a']
    archive = git('archive', full, *paths)
    env = os.environ.copy()
    env.pop('RUSTC_WRAPPER', None)
    target = ROOT/'target/shout-9ae353e-lead-check'
    env['CARGO_TARGET_DIR'] = str(target)
    env['MAGNETAR_THREADS'] = '2'
    env['RAYON_NUM_THREADS'] = '2'
    commands = []
    with tempfile.TemporaryDirectory(prefix='.shout-independent-', dir=ROOT) as t:
        tree = Path(t)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(tree, filter='data')
        packet = tree/'artifacts/proof-size/shout-a'
        proof = {side:(packet/side/'proof.bin').read_bytes() for side in ['before','after']}
        sections = {side:outer(raw) for side,raw in proof.items()}
        assert sections['before'] == sections['after']
        assert len(proof['after']) == 457220 and sections['after']['Shout']['bytes'] == 4172
        assert sections['after']['Mosaic']['bytes'] == 261576
        refused = []
        for name,raw in [('truncated',proof['after'][:-1]),('appended',proof['after']+b'\0')]:
            try:
                outer(raw)
            except ValueError:
                refused.append(name)
            else:
                raise AssertionError('parser accepted '+name)
        assert len(refused) == 2
        binding = json.loads((packet/'final-binding.json').read_text())
        hashes = {p:sha((tree/p).read_bytes()) for p in binding['candidate_source_sha256']}
        assert hashes == binding['candidate_source_sha256']
        commands.append(run(['python3',str(packet/'recheck_receipts.py')],tree,env,'frozen.log'))
        commands.append(run(['python3',str(packet/'conditional_ledger.py')],tree,env,'ledger.log'))
        commands.append(run(['cargo','test','--release','--offline','--locked','-p','mprove','--lib','shout_','--','--nocapture'],tree,env,'focused.log'))
        commands.append(run(['cargo','build','--release','--offline','--locked','-p','mprove','--bin','magnetar-verify'],tree,env,'verify-build.log'))
        budget_start = sections['after']['budget']['offset']
        assert sections['after']['budget']['bytes'] == 4
        budget = int.from_bytes(proof['after'][budget_start:budget_start+4], 'little')
        verify = [str(target/'release/magnetar-verify'),'--vk',str(packet/'after/vk.bin'),'--proof',str(packet/'after/proof.bin'),'--public',str(packet/'after/public.json'),'--cycles',str(budget)]
        commands.append(run(verify,tree,env,'honest.log'))
        bad = bytearray(proof['after'])
        bad[sections['after']['Shout']['end']-1] ^= 0x80
        for label,raw in [('shout-last-high-limb',bytes(bad)),('truncated',proof['after'][:-17])]:
            path=tree/(label+'.bin');path.write_bytes(raw)
            changed_argv=verify.copy();changed_argv[4]=str(path)
            commands.append(run(changed_argv,tree,env,label+'.log',expected=1))
        result=dict(kind='evidence',evidence_commit=full,production_patch=SOURCE,
                    lead_parent_commit=git('rev-parse','HEAD').decode().strip(),
                    script_sha256=sha(Path(__file__).read_bytes()),source_sha256=hashes,
                    proof_sha256={k:sha(v) for k,v in proof.items()},
                    proof_bytes={k:len(v) for k,v in proof.items()},sections=sections,
                    independent_parser_canaries_refused=refused,commands=commands,
                    native_guest_proofs_generated=0,security_bits='UNKNOWN',manifest_bits=0,
                    scope='Frozen receipt/byte recheck and rebuilt actual verifier on existing AFTER proof; no large prove, speed gain or whole-system certificate.')
        (DEST/'receipt.json').write_text(json.dumps(result,indent=2)+'\n')
        print('LEAD_SHOUT_RECHECK_PASS bytes=457220->457220 Shout=4172 Mosaic=261576 focused=6 honest=1 rejected=2 parser_canaries=2 guest_proves=0')


if __name__ == '__main__':
    main()
