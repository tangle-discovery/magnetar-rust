#!/usr/bin/env python3
"""Current ELF outputs/counts under the inherited, corrected Python reference.

This diagnostic does not run QEMU, a prover, or the private acceptance check.
It preserves the distinct lineage of the interpreter and workload models.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import platform
import secrets
import subprocess
import sys


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def token_output(name, seed):
    vals = [int.from_bytes(seed[i:] + seed[:i], 'little') for i in (0, 8, 16, 24)]
    sender, recipient, amount, allowance = vals
    modulus = 1 << 256
    enc = lambda n: n.to_bytes(32, 'little')
    if name == 'erc20-mixed-block':
        mask = 0
        for i in range(8):
            source, dest, amount_i = i % 4, (i + 1) % 4, seed[i]
            if vals[source] >= amount_i and vals[dest] + amount_i < modulus:
                vals[source] -= amount_i
                vals[dest] += amount_i
                mask |= 1 << i
        return mask.to_bytes(8, 'little') + b''.join(map(enc, vals))
    success = sender >= amount
    if name != 'evm-erc20-transfer':
        success &= recipient + amount < modulus
    if name == 'erc20-transfer-from':
        success &= allowance >= amount
    if success:
        sender -= amount
        recipient = (recipient + amount) % modulus
        allowance -= amount
    output = int(success).to_bytes(8, 'little') + enc(sender) + enc(recipient)
    if name == 'erc20-transfer-from':
        output += enc(allowance)
    return output


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--seeds', type=Path, help='reuse exact recorded seed mapping')
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[3]
    dest = args.out.resolve()
    dest.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(repo / 'scripts/referee'))
    sys.path.insert(0, str(repo / 'artifacts/reference-rv64i'))
    from models import MODELS
    from qemu_abi import elf
    spec = importlib.util.spec_from_file_location(
        'corrected_rvref', repo / 'artifacts/reference-rv64i/corrected/rvref.py')
    reference = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reference)
    seeds = json.loads(args.seeds.read_text()) if args.seeds else {
        'zero': bytes(32).hex(),
        'sequential': bytes(range(32)).hex(),
        'ones': (b'\xff' * 32).hex(),
        'alternating': (b'\xaa\x55' * 16).hex(),
        'fresh0': secrets.token_hex(32),
    }
    assert all(len(bytes.fromhex(seed)) == 32 for seed in seeds.values())
    (dest / 'seeds.json').write_text(json.dumps(seeds, indent=2) + '\n')
    manifest = json.loads((repo / 'magnetar.json').read_text())
    rows = []
    for name, filename in manifest['guests'].items():
        image_path = repo / filename
        _, entry, segments = elf(image_path)
        for label, seed_hex in seeds.items():
            seed = bytes.fromhex(seed_hex)
            vm = reference.VM(segments, entry, max_cycles=1 << 22)
            actual = vm.run(seed)
            expected = MODELS[name](seed) if name in MODELS else token_output(name, seed)
            row = dict(guest=name, seed_label=label, seed_hex=seed_hex,
                       elf_path=filename, elf_sha256=digest(image_path),
                       retired=vm.cycles, within_4096=vm.cycles <= 4096,
                       output_hex=actual.hex(), expected_hex=expected.hex(),
                       output_match=actual == expected)
            rows.append(row)
        counts = [row['retired'] for row in rows if row['guest'] == name]
        print(f'{name}: retired={min(counts)}..{max(counts)} '
              f'within4096={all(n <= 4096 for n in counts)}', flush=True)
    source_paths = ['artifacts/reference-rv64i/corrected/rvref.py',
                    'artifacts/reference-rv64i/qemu_abi.py', 'scripts/referee/models.py',
                    'artifacts/verify-growth/lead-a/reference-baseline.py', 'magnetar.json']
    report = dict(source_commit=subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=repo, text=True).strip(),
        source_hashes={name: digest(repo / name) for name in source_paths},
        host=platform.uname()._asdict(),
        command=sys.argv, python=sys.version, rows=rows,
        scope='Corrected Python referee and independent workload models only; '
              'not fresh QEMU/native proof/hidden acceptance evidence. Full guest '
              'runs have budget 2^22; within4096 is assessed from observed retired count.')
    for name, path in [('cpu_max', '/sys/fs/cgroup/cpu.max'),
                       ('memory_max', '/sys/fs/cgroup/memory.max'),
                       ('cpuset', '/sys/fs/cgroup/cpuset.cpus.effective')]:
        try:
            report[name] = Path(path).read_text().strip()
        except OSError as error:
            report[name] = str(error)
    report['cpu_model'] = next((line.split(':', 1)[1].strip()
                               for line in Path('/proc/cpuinfo').read_text().splitlines()
                               if line.startswith('model name')), 'UNKNOWN')
    (dest / 'receipt.json').write_text(json.dumps(report, indent=2) + '\n')
    mismatches = sum(not row['output_match'] for row in rows)
    print(f'PYTHON_REFERENCE_BASELINE cases={len(rows)} output_mismatches={mismatches}')
    return bool(mismatches)


if __name__ == '__main__':
    sys.exit(main())
