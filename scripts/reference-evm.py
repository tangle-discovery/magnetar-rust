#!/usr/bin/env python3
"""Compare the delivered EVM guest's output with the official Geth EVM tool.

Geth is an independent reference, not a build dependency. Its execution errors
are read from stdout: this version of `evm run` also exits zero on VM errors.
The fixed commission bytecode has an invalid jump target on failure; exceptional
halt restores storage, giving the same public failure output as a revert.
"""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import platform
import subprocess

CODE = '60403560003554818110601d5781900360003555602035540160203555005b60006000fd'
ADDRESS = '0x00000000000000000000000000000000000000aa'


def h256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def reference_seeds():
    seeds = [bytes(32), bytes([255]) * 32, bytes(range(32)), bytes(reversed(range(32)))]
    seeds += [i.to_bytes(8, 'little') * 4 for i in [1, 2, 2**63, 2**64 - 1]]
    seeds += [hashlib.sha256(b'magnetar-reference-evm-j:' + i.to_bytes(4, 'little')).digest()
              for i in range(64)]
    return seeds


def validate(rows):
    expected = [seed.hex() for seed in reference_seeds()]
    # Some named boundary patterns intentionally coincide. Check their exact
    # multiplicities, rather than silently replacing the matrix with a set.
    from collections import Counter
    if len(rows) != len(expected) or Counter(row['seed_hex'] for row in rows) != Counter(expected):
        raise ValueError('missing, duplicated or substituted reference cases')
    for row in rows:
        if row['reference_exit'] != 0 or row['guest_exit'] != 0:
            raise ValueError('reference or guest process failed')
        if len(bytes.fromhex(row['seed_hex'])) != 32:
            raise ValueError('bad seed')
        if len(bytes.fromhex(row['reference_output'])) != 72:
            raise ValueError('missing independent output')
        if row['guest_output'] != row['reference_output']:
            raise ValueError('independent execution mismatch')
        if row['reference_error'] and not any(term in row['reference_error'] for term in
                                              ['invalid jump destination', 'execution reverted']):
            raise ValueError('unexpected EVM error')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--evm', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    root = Path(__file__).resolve().parents[1]
    dest = args.out.resolve()
    dest.mkdir(parents=True, exist_ok=False)
    evm = args.evm.resolve()
    runner = root / 'target/release/rvrun'
    guest = root / 'guests/evm-erc20-transfer.elf'
    version = subprocess.check_output([str(evm), '--version'], text=True).strip()
    seeds = reference_seeds()
    rows = []
    for i, seed in enumerate(seeds):
        from_value = int.from_bytes(seed, 'little')
        to_value = int.from_bytes(seed[8:] + seed[:8], 'little')
        amount = int.from_bytes(seed[16:] + seed[:16], 'little')
        calldata = bytes(32) + (1).to_bytes(32, 'big') + amount.to_bytes(32, 'big')
        genesis = {'config': {'chainId': 1}, 'gasLimit': '0x989680', 'difficulty': '0x1',
                   'alloc': {ADDRESS[2:]: {'balance': '0x0', 'storage': {
                       '0x' + '00' * 32: '0x' + from_value.to_bytes(32, 'big').hex(),
                       '0x' + '00' * 31 + '01': '0x' + to_value.to_bytes(32, 'big').hex()}}}}
        prestate = dest / f'{i:03d}-prestate.json'
        prestate.write_text(json.dumps(genesis, indent=2) + '\n')
        argv = [str(evm), 'run', '--dump', '--prestate', str(prestate), '--receiver', ADDRESS,
                '--input', calldata.hex(), CODE]
        ref = subprocess.run(argv, text=True, capture_output=True, timeout=30)
        (dest / f'{i:03d}-geth.stdout').write_text(ref.stdout)
        (dest / f'{i:03d}-geth.stderr').write_text(ref.stderr)
        start = ref.stdout.find('{')
        if start < 0:
            raise ValueError('Geth emitted no state dump: ' + ref.stdout + ref.stderr)
        state, consumed = json.JSONDecoder().raw_decode(ref.stdout[start:])
        tail = ref.stdout[start + consumed:]
        error = tail.split('error:', 1)[1].strip() if 'error:' in tail else ''
        account = next((v for k, v in state['accounts'].items() if k.lower() == ADDRESS), None)
        if account is None:
            raise ValueError('reference receiver absent')
        storage = {int(k, 16): int(v, 16) for k, v in account.get('storage', {}).items()}
        expected = ((0 if error else 1).to_bytes(8, 'little')
                    + storage.get(0, 0).to_bytes(32, 'little')
                    + storage.get(1, 0).to_bytes(32, 'little')).hex()
        guest_argv = [str(runner), str(guest), seed.hex(), '--cycles', '1048576']
        got = subprocess.run(guest_argv, text=True, capture_output=True, timeout=30)
        (dest / f'{i:03d}-guest.stdout').write_text(got.stdout)
        (dest / f'{i:03d}-guest.stderr').write_text(got.stderr)
        rows.append({'seed_hex': seed.hex(), 'calldata_hex': calldata.hex(),
                     'prestate': prestate.name, 'reference_argv': argv, 'guest_argv': guest_argv,
                     'reference_exit': ref.returncode, 'guest_exit': got.returncode,
                     'reference_error': error, 'reference_output': expected,
                     'guest_output': got.stdout.strip()})
    validate(rows)
    canaries = []
    for name in ['changed-output', 'missing-output', 'failed-reference', 'empty-report', 'bad-seed',
                 'missing-case', 'duplicate-case']:
        degraded = json.loads(json.dumps(rows))
        if name == 'changed-output':
            degraded[0]['guest_output'] = 'ff' + degraded[0]['guest_output'][2:]
        elif name == 'missing-output':
            degraded[0]['reference_output'] = ''
        elif name == 'failed-reference':
            degraded[0]['reference_exit'] = 1
        elif name == 'empty-report':
            degraded = []
        elif name == 'missing-case':
            degraded.pop()
        elif name == 'duplicate-case':
            degraded[-1] = degraded[0]
        else:
            degraded[0]['seed_hex'] = 'NaN'
        try:
            validate(degraded)
        except (ValueError, KeyError, TypeError):
            canaries.append({'name': name, 'rejected': True})
        else:
            raise ValueError('invalid report accepted: ' + name)
    report = {'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip(),
              'host': platform.node(), 'reference': version,
              'reference_archive_url': 'https://gethstore.blob.core.windows.net/builds/geth-alltools-linux-amd64-1.17.10-1df30b18.tar.gz',
              'code_hex': CODE, 'rows': rows, 'calibration': canaries,
              'hashes': {'evm': h256(evm), 'rvrun': h256(runner), 'guest': h256(guest),
                         'script': h256(Path(__file__))},
              'scope': 'Guest output agreement with real Geth on the exact commissioned bytecode/calldata/storage. No proof soundness, strict4096budget, second-zkVM or complete EVM equivalence conclusion.'}
    report['artifacts'] = {p.name: h256(p) for p in dest.iterdir() if p.is_file()}
    (dest / 'receipt.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f'GETH_GUEST_REFERENCE_PASS cases={len(rows)} calibration={len(canaries)}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
