#!/usr/bin/env python3
"""Read-only accounting of retained proofs. Never launches a prover or verifier.

READY means the supplied files agree with their receipt, not native acceptance
or live process accounting. A RUNNING row is a snapshot, not proof of liveness.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

SEED = 'c8b59506d55185f43f8e46451f43e8adbf4439df7102a668a35f37edbc6af222'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def account(pair):
    errors = []
    result = {'growth': 'UNKNOWN pending paired true traces',
              'live_process_state': 'UNKNOWN: receipt is not a liveness observation',
              'proofs': {}, 'errors': errors, 'native_acceptance': 'UNASSESSED'}
    try:
        receipt = json.loads((pair/'proofs-receipt.json').read_text())
        fixtures = json.loads((pair/'fixtures.json').read_text())
        if not isinstance(fixtures, list) or sorted(f['k'] for f in fixtures) != [12, 20]:
            raise ValueError('expected exactly fixtures e12/e20')
        if (pair/'seed.bin').read_bytes().hex() != SEED:
            raise ValueError('seed bytes differ from frozen input')
    except (OSError, ValueError, KeyError, TypeError) as exc:
        errors.append('metadata: '+str(exc))
        result['ready_for_native_verify'] = False
        return result
    result['receipt_source_commit'] = receipt.get('source_commit')
    result['receipt_binary_hashes'] = receipt.get('binary_hashes')
    result['recorded_running_commands'] = [c['argv'] for c in receipt.get('commands', [])
                                           if c.get('status') == 'RUNNING']
    for f in fixtures:
        k, n = f['k'], 1 << f['k']
        name = f'e{k}'
        state = {'valid_retained_artifact': False}
        result['proofs'][name] = state
        try:
            if f['requested_rows'] != n or f['expected_retired'] != n or f['seed_hex'] != SEED:
                raise ValueError('fixture retirement/input differs from fixed gate')
            if sha(pair/f['elf']) != f['elf_sha256']:
                raise ValueError('ELF hash mismatch')
            d = pair/name
            vk = (d/'vk.bin').read_bytes()
            proof = (d/'proof.bin').read_bytes()
            public = json.loads((d/'public.json').read_text())
            if not 0 < len(vk) <= 4096:
                raise ValueError('VK outside 1..4096 bytes')
            if len(proof) < 24:
                raise ValueError('truncated proof header')
            header = struct.unpack_from('<IIIIII', proof)
            if header[:4] != (1346847053, 1, k+1, n) or header[5] != n:
                raise ValueError('proof header does not bind true retirement/request')
            if public != {'program': f['elf_sha256'], 'input': SEED, 'output': f['output_hex_reference']}:
                raise ValueError('public program/input/output differs from frozen reference')
            recorded = receipt.get('proofs', {}).get(name)
            if not isinstance(recorded, dict):
                raise ValueError('proof bytes lack completed original/recovery emission receipt')
            for file in ['vk.bin', 'proof.bin', 'public.json']:
                if sha(d/file) != recorded['hashes'][file]:
                    raise ValueError(file+' hash differs from emission receipt')
            if recorded['bytes'] != len(proof) or recorded['vk_bytes'] != len(vk):
                raise ValueError('recorded byte sizes differ')
            if recorded['header_u32'] != list(header):
                raise ValueError('recorded proof header differs')
            state.update(valid_retained_artifact=True, retired=n, header_u32=list(header),
                         proof_bytes=len(proof), vk_bytes=len(vk),
                         proof_sha256=sha(d/'proof.bin'))
        except (OSError, ValueError, KeyError, TypeError, struct.error) as exc:
            errors.append(name+': '+str(exc))
    result['ready_for_native_verify'] = not errors
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pair', type=Path, default=Path(__file__).resolve().parent/'inherited/paired')
    args = parser.parse_args()
    result = account(args.pair)
    print(json.dumps(result, indent=2))
    print('RETAINED_PAIR_READY' if result['ready_for_native_verify'] else 'RETAINED_PAIR_INCOMPLETE')
    return 0 if result['ready_for_native_verify'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
