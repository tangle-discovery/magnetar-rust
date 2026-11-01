#!/usr/bin/env python3
"""Owned native prover/verifier controls and exact eleven-section byte ruler.

This short halted trace is a composition diagnostic, never a true 2^20 result.
Malformed artifacts are transient; their recipes, hashes and exact outputs are
recorded alongside the complete honest proof for reproducibility.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import tempfile
import time


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('label')
    parser.add_argument('--compare', type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    dest = root / 'artifacts/proof-size/shout-a' / args.label
    dest.mkdir(parents=True, exist_ok=False)
    bins = root / 'target/release'
    guest = root / 'guests/fibonacci.elf'
    seed, key, proof, public = [dest / p for p in ['seed.bin', 'vk.bin', 'proof.bin', 'public.json']]
    seed.write_bytes(bytes(range(32)))
    commands = []

    def run(name, arguments, accept=True):
        argv = [str(bins / name), *map(str, arguments)]
        start = time.monotonic()
        p = subprocess.run(argv, cwd=dest, capture_output=True)
        ordinal = len(commands)
        (dest / f'{ordinal:02d}-{name}.stdout').write_bytes(p.stdout)
        (dest / f'{ordinal:02d}-{name}.stderr').write_bytes(p.stderr)
        commands.append({'argv': argv, 'exit': p.returncode, 'wall_s': time.monotonic() - start,
                         'stdout_sha256': sha(p.stdout), 'stderr_sha256': sha(p.stderr)})
        assert (p.returncode == 0) == accept, commands[-1]

    run('magnetar-preprocess', ['--program', guest, '--vk', key])
    run('magnetar-prove', ['--program', guest, '--input', seed, '--cycles', 4096,
                          '--proof', proof, '--public', public])
    verify_args = ['--vk', key, '--cycles', 4096, '--proof', proof, '--public', public]
    run('magnetar-verify', verify_args)
    data = proof.read_bytes()
    sections = []
    offset = 16
    for name in ['budget', 'VS', 'registers', 'RAM', 'tape', 'scan', 'state', 'shift', 'store', 'Shout', 'Mosaic']:
        length, = struct.unpack_from('<I', data, offset)
        offset += 4
        assert offset + length <= len(data)
        sections.append({'name': name, 'offset': offset, 'bytes': length})
        offset += length
    assert offset == len(data)
    assert sections[0]['bytes'] == 4
    assert struct.unpack_from('<I', data, sections[0]['offset'])[0] == 4096
    shout = next(s for s in sections if s['name'] == 'Shout')
    blob = data[shout['offset']:shout['offset'] + shout['bytes']]
    count, = struct.unpack_from('<I', blob)
    assert count == 2
    cursor = 4
    sumchecks = []
    for i in range(count):
        length, = struct.unpack_from('<I', blob, cursor)
        cursor += 4
        end = cursor + length
        rounds, = struct.unpack_from('<I', blob, cursor)
        cursor += 4
        coeffs = []
        for _ in range(rounds):
            size, = struct.unpack_from('<I', blob, cursor)
            cursor += 4
            coeffs.append(size)
            cursor += 32 * size
        finals, = struct.unpack_from('<I', blob, cursor)
        cursor += 4 + 32 * finals
        assert cursor == end
        fields = 32 * (sum(coeffs) + finals)
        framing = 8 + 4 * rounds
        assert length == fields + framing
        sumchecks.append({'index': i, 'bytes': length, 'rounds': rounds, 'coeffs': coeffs,
                          'degree_sum': sum(n - 1 for n in coeffs), 'finals': finals,
                          'field_bytes': fields, 'framing_bytes': framing})
    assert cursor == len(blob)
    assert 4 + sum(4 + sc['bytes'] for sc in sumchecks) == shout['bytes']
    mutations = []
    with tempfile.TemporaryDirectory(prefix='shout-controls-', dir=dest) as tmp:
        tmp = Path(tmp)
        for label, content, recipe in [
            ('shout-high-limb', data[:shout['offset'] + 32] +
             bytes([data[shout['offset'] + 32] ^ 1]) + data[shout['offset'] + 33:],
             {'xor_byte': shout['offset'] + 32, 'mask': 1}),
            ('truncated', data[:-1], {'truncate': 1}),
        ]:
            bad = tmp / (label + '.bin')
            bad.write_bytes(content)
            run('magnetar-verify', ['--vk', key, '--cycles', 4096, '--proof', bad, '--public', public], False)
            mutations.append({'name': label, 'recipe': recipe, 'sha256': sha(content), 'bytes': len(content)})
        pub = json.loads(public.read_text())
        output = pub['output']
        assert isinstance(output, str) and output
        pub['output'] = ('1' if output[0] != '1' else '0') + output[1:]
        wrong = tmp / 'wrong-output.json'
        wrong.write_text(json.dumps(pub) + '\n')
        run('magnetar-verify', ['--vk', key, '--cycles', 4096, '--proof', proof, '--public', wrong], False)
        mutations.append({'name': 'wrong-output', 'json': pub, 'sha256': sha(wrong.read_bytes())})
        other = tmp / 'other-vk.bin'
        run('magnetar-preprocess', ['--program', root / 'guests/hot-cell-increment.elf', '--vk', other])
        run('magnetar-verify', ['--vk', other, '--cycles', 4096, '--proof', proof, '--public', public], False)
        mutations.append({'name': 'cross-key', 'other_key_hex': other.read_bytes().hex()})
        run('magnetar-verify', ['--vk', key, '--cycles', 4097, '--proof', proof, '--public', public], False)
        mutations.append({'name': 'wrong-budget', 'cycles': 4097})
    receipt = {
        'source': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip(),
        'branch': subprocess.check_output(['git', 'branch', '--show-current'], cwd=root, text=True).strip(),
        'dirty_files': subprocess.check_output(['git', 'diff', '--name-only'], cwd=root, text=True).splitlines(),
        'hardware': {'machine': platform.machine(), 'hostname': platform.node(),
                     'cpu': next(l.split(':', 1)[1].strip() for l in Path('/proc/cpuinfo').read_text().splitlines() if l.startswith('model name')),
                     'cpu_max': Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
                     'memory_max': Path('/sys/fs/cgroup/memory.max').read_text().strip()},
        'hashes': {str(p.relative_to(root)): sha(p.read_bytes()) for p in
                   [guest, seed, key, proof, public, *(bins / n for n in ['magnetar-preprocess', 'magnetar-prove', 'magnetar-verify'])]},
        'production_hashes': {str(p.relative_to(root)): sha(p.read_bytes()) for p in sorted((root / 'crates').glob('*/src/**/*.rs'))},
        'log_t': struct.unpack_from('<I', data, 8)[0], 'retired': struct.unpack_from('<I', data, 12)[0],
        'requested_cycles': 4096, 'proof_bytes': len(data), 'vk_bytes': key.stat().st_size,
        'sections': sections, 'shout_sumchecks': sumchecks,
        'framing_bytes': 16 + 4 * len(sections), 'total_field_codec': 'F256 values are 32 bytes lo||hi',
        'raw_shout_claims': {'OHF': 6, 'Pc': 1, 'Fetch': 1, 'ROM': 1},
        'unique_shout_claims': {'OHF': 3, 'Pc': 1, 'Fetch': 1, 'ROM': 1},
        'pcs_implementation': 'canonical mprove::pcs -> mpcs mosaic/ringswitch/evalarg',
        'commands': commands, 'rejections': mutations,
        'security_bits': json.loads((root / 'magnetar.json').read_text())['security_bits'],
        'parameters': json.loads((root / 'magnetar.json').read_text())['parameters'],
        'true_2_20': 'UNKNOWN; anatomy owner has independent source-bound evidence',
        'scope': 'short halted Fibonacci; verifier cwd has no ELF, no OS read-denial claim; no benchmark or security certificate',
    }
    assert sum(s['bytes'] for s in sections) + receipt['framing_bytes'] == len(data)
    if args.compare:
        before = json.loads(args.compare.read_text())
        receipt['matched_before_after'] = {'before_bytes': before['proof_bytes'], 'after_bytes': len(data),
                                          'delta': len(data) - before['proof_bytes'],
                                          'same_sections': before['sections'] == sections,
                                          'same_proof': before['hashes'][next(k for k in before['hashes'] if k.endswith('/proof.bin'))] == sha(data)}
        # A transcript repair changes honest proof bytes. The matched ruler
        # measures the result; it never requires an unchanged challenge stream.
    (dest / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps({k: receipt[k] for k in ['proof_bytes', 'log_t', 'retired', 'security_bits', 'true_2_20']}))
    print('NATIVE_HONEST_AND_FIVE_REJECTIONS_PASS')


if __name__ == '__main__':
    main()
