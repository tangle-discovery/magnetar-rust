#!/usr/bin/env python3
"""Run the frozen pair verifier only after accounting, then wrong-input controls.

Use --repo for the recovered ORIGINAL implementation worktree. Never invokes
the proofs phase. No timing interpretation is made across implementation regimes.
"""
import argparse
import datetime
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time

sys.dont_write_bytecode = True
BASE = Path(__file__).resolve().parent


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def preflight(repo):
    accountant = load(BASE/'account-retained.py', 'retained_accountant')
    base = repo/'artifacts/verify-growth/growth-a'
    pair = base/'paired'
    evidence = accountant.account(pair)
    errors = list(evidence['errors'])
    try:
        receipt = json.loads((pair/'proofs-receipt.json').read_text())
        expected = json.loads((BASE/'inherited/paired/proofs-receipt.json').read_text())
        if receipt.get('binary_hashes') != expected['binary_hashes']:
            errors.append('original prove binary identity differs from frozen receipt')
        for name, digest in expected['binary_hashes'].items():
            path = repo/'target/release'/name
            if not path.is_file() or accountant.sha(path) != digest:
                errors.append('original native binary missing/different: '+name)
        # Compare file contents, not HEAD: evidence-only commits are allowed.
        original = json.loads((BASE/'admission-native-source.json').read_text())
        for name, digest in original['source_hashes'].items():
            path = repo/name
            if not path.is_file() or accountant.sha(path) != digest:
                errors.append('original implementation source missing/different: '+name)
        if accountant.sha(base/'run-pair.py') != accountant.sha(BASE/'inherited/run-pair.py'):
            errors.append('frozen pair driver changed')
    except (OSError, ValueError, KeyError, TypeError) as exc:
        errors.append('provenance: '+str(exc))
    evidence['preflight_errors'] = errors
    evidence['ready_for_original_driver'] = not errors
    return evidence


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo', type=Path, required=True)
    ap.add_argument('--preflight-only', action='store_true')
    args = ap.parse_args()
    repo = args.repo.resolve()
    evidence = preflight(repo)
    print(json.dumps(evidence, indent=2), flush=True)
    if not evidence['ready_for_original_driver']:
        print('RETAINED_VERIFY_BLOCKED; no child launched', flush=True)
        return 2
    if args.preflight_only:
        print('RETAINED_VERIFY_PREFLIGHT_READY; no child launched')
        return 0
    # Execute the explicitly requested original command after the guard passes.
    subprocess.run([sys.executable, 'artifacts/verify-growth/growth-a/run-pair.py', '--phase', 'verify'],
                   cwd=repo, check=True)
    driver = load(repo/'artifacts/verify-growth/growth-a/run-pair.py', 'original_pair_driver')
    pair = repo/'artifacts/verify-growth/growth-a/paired'
    jail = pair/'jail'
    output = pair/'wrong-input-recovery-receipt.json'
    result = {'kind': 'check', 'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'scope': 'supplemental wrong-input controls on exact original pair; no security certificate',
              'commands': [], 'preflight': evidence, 'assessment': 'INCOMPLETE'}
    def save():
        output.write_text(json.dumps(result, indent=2)+'\n')
    save()
    env = dict(os.environ)
    for name in ['MAGNETAR_TIMING', 'MAGNETAR_RSS', 'MAGNETAR_VERIFY_REPEAT']:
        env.pop(name, None)
    env['MAGNETAR_THREADS'] = '6'
    for k in [12, 20]:
        public = json.loads((jail/f'e{k}-public.json').read_text())
        modified = bytearray.fromhex(public['input'])
        modified[0] ^= 1
        public['input'] = modified.hex()
        changed = jail/f'e{k}-wrong-input.json'
        changed.write_text(json.dumps(public)+'\n')
        argv = [str(jail/'magnetar-verify'), '--vk', str(jail/f'e{k}-vk.bin'),
                '--cycles', str(1 << k), '--proof', str(jail/f'e{k}-proof.bin'), '--public', str(changed)]
        row = {'argv': argv, 'cwd': str(jail), 'landlock': True,
               'changed_public_sha256': driver.sha(changed), 'status': 'RUNNING',
               'environment': {n: env.get(n) for n in ['MAGNETAR_THREADS', 'MAGNETAR_TIMING', 'MAGNETAR_RSS', 'MAGNETAR_VERIFY_REPEAT']}}
        result['commands'].append(row)
        save()
        start = time.monotonic_ns()
        native = subprocess.run(argv, cwd=jail, env=env, capture_output=True, text=True,
                                preexec_fn=lambda: driver.landlock(jail))
        row.update(status='FINISHED', exit=native.returncode, stdout=native.stdout,
                   stderr=native.stderr, wall_ns=time.monotonic_ns()-start)
        save()
        if native.returncode <= 0 or 'REJECT' not in native.stdout+native.stderr:
            result['assessment'] = 'WRONG_INPUT_CONTROL_FAILED'
            save()
            print(result['assessment'])
            return 1
    result['assessment'] = 'WRONG_INPUT_CONTROLS_PASS'
    save()
    print(result['assessment'])
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
