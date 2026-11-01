#!/usr/bin/env python3
"""Reverify retained large proof, partition it, and compare worker evidence."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--repo', type=Path, required=True)
    p.add_argument('--worktree', type=Path, required=True)
    p.add_argument('--decoder', type=Path, required=True)
    a = p.parse_args()
    base = a.repo / 'artifacts/proof-size/run-j'
    folder = base / 'native-current-e20'
    receipt = json.loads((folder/'receipt.json').read_text())
    raw = (folder/'proof.bin').read_bytes()
    assert hashlib.sha256(raw).hexdigest() == receipt['proof_sha256']
    production = ['crates/mprove/src', 'crates/mpcs', 'crates/mfield',
                  'crates/mhash', 'crates/mmem', 'crates/mpoly',
                  'Cargo.toml', 'Cargo.lock', '.cargo', 'magnetar.json']
    assert not subprocess.check_output(['git', 'diff', receipt['source_commit'],
        'HEAD', '--', *production], cwd=a.worktree)
    argv = [str(a.decoder.resolve()), *[str((folder/n).resolve())
             for n in ['proof.bin', 'vk.bin', 'public.json']]]
    run = subprocess.run(argv, capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    (base/'current-full-decode.log').write_text(run.stdout)
    geometry = {}
    for line in run.stdout.splitlines():
        if line.startswith('ACCEPT_ROUNDTRIP '):
            geometry.update({k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', line)})
        elif line.startswith(('G {', 'ROM {', 'RAM0 {')):
            k, v = line.split(' ', 1)
            geometry[k] = json.loads(v)
    spec = importlib.util.spec_from_file_location('worker_parser', base/'account-current-parser.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    current = module.parse(raw, geometry)
    worker_ref = 'e4b82d3e71da117b95e9c665ef567f5a6572dcec'
    prefix = 'artifacts/proof-size/accounting-current-j/lead-current-e20/'
    def read(name):
        return json.loads(subprocess.check_output(['git', 'show', worker_ref+':'+prefix+name],
                                                 cwd=a.repo, text=True))
    stored = read('account.json')
    for key in ['format', 'sections', 'categories', 'geometry', 'sum_to_length']:
        assert current[key] == stored[key], key
    controls = {}
    for name in ['account-controls', 'table-controls', 'proof-controls', 'format-controls']:
        r = read(name+'.json')
        rows = r.get('controls', r.get('records'))
        assert len(rows) == r['count'] and r['verdict'].endswith('PASS')
        if 'controls' in r:
            assert all(x['result'] == 'REJECT' for x in rows)
        else:
            for x in rows:
                if 'exit' in x:
                    assert (x['exit'] == 0) == x['expected_accept']
                else:
                    assert x['verifier_exit'] != 0
                    assert (x['decoder_exit'] == 0) == x['decoder_expected_accept']
        controls[name] = {'count': len(rows), 'verdict': r['verdict'],
                          'scope': 'worker-executed receipts reviewed here; not rerun here'}
    report = {k: v for k, v in current.items() if k != 'leaves'}
    report.update({'proof_sha256': receipt['proof_sha256'],
        'producer_source': receipt['source_commit'],
        'validation_source': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=a.worktree, text=True).strip(),
        'validation_difference': 'test-only commit25f49c1 and this decoder example; production source identical',
        'worker_reference': worker_ref, 'command': argv, 'exit': run.returncode,
        'decoder_sha256': hashlib.sha256(a.decoder.read_bytes()).hexdigest(),
        'parser_sha256': hashlib.sha256((base/'account-current-parser.py').read_bytes()).hexdigest(),
        'decoder_source_sha256': hashlib.sha256((base/'account-current-decode.rs').read_bytes()).hexdigest(),
        'controls_reviewed': controls, 'leaf_count': len(current['leaves']),
        'scope': 'fresh native verification and every-byte partition; independent execution of worker parser; no new prove',
        'target_bits': 120, 'manifest_security_bits': 0})
    (base/'current-full-account-review.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({k: report[k] for k in ['proof_bytes', 'categories', 'sum_to_length', 'controls_reviewed']}))


if __name__ == '__main__':
    main()
