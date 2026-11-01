#!/usr/bin/env python3
"""Replay the preserved RV64I candidate and strict native proof controls."""
import hashlib
import argparse
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE / 'guest-ref'))
from rvref import VM
from qemu_abi import elf
from models import MODELS


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    base = ROOT / 'artifacts/verify-growth/guest-fit-j'
    original = json.loads((base / 'checked/receipt.json').read_text())
    candidate = base / 'variants/final/keccak-f1600.elf'
    assert sha(candidate) == 'e50ca6f6e7d0d253a9b00860b7cebba9f56ababa7a5951961f0e26e76f31e784'
    _, entry, segments = elf(candidate)
    development = []
    for row in original['development']:
        seed = bytes.fromhex(row['seed_hex'])
        vm = VM(segments, entry, max_cycles=1 << 20)
        vm.input = seed
        while not vm.halted:
            vm.step()
        assert vm.cycles == row['retired']
        assert bytes(vm.out) == MODELS['keccak-f1600'](seed) == bytes.fromhex(row['output_hex'])
        development.append({'seed_hex': row['seed_hex'], 'retired': vm.cycles, 'output_sha256': hashlib.sha256(bytes(vm.out)).hexdigest()})
    assert len(development) == 37
    destination = args.out.resolve()
    destination.mkdir(parents=True, exist_ok=False)
    commands = []

    def run(argv, expected):
        proc = subprocess.run([str(x) for x in argv], cwd=destination, text=True, capture_output=True)
        log = destination / f'command-{len(commands)}.log'
        log.write_text(proc.stdout + proc.stderr)
        assert proc.returncode == expected, (argv, proc.returncode, proc.stderr[-300:])
        commands.append({'argv': list(map(str, argv)), 'exit': proc.returncode, 'log': log.name, 'log_sha256': sha(log)})

    for i in range(4):
        directory = base / 'checked' / str(i)
        n = development[i]['retired']
        for budget in [4096, n - 1]:
            proof = destination / f'overrun-{i}-{budget}.bin'
            public = destination / f'overrun-{i}-{budget}.json'
            run([ROOT / 'target/release/magnetar-prove', '--program', candidate,
                 '--input', directory / 'input.bin', '--cycles', budget, '--proof', proof, '--public', public], 1)
            assert not proof.exists() and not public.exists()
        for encoded in [n, n + 1]:
            proof, public = directory / f'proof-{encoded}.bin', directory / f'public-{encoded}.json'
            for requested in [4096, n - 1, n, n + 1]:
                run([ROOT / 'target/release/magnetar-verify', '--vk', directory / 'vk.bin',
                     '--cycles', requested, '--proof', proof, '--public', public], 0 if requested == encoded else 1)
    assert len(commands) == 40
    result = {'kind': 'evidence', 'verdict': 'INDEPENDENT_GUEST_PARTIAL_REPLAY_PASS',
              'scope': 'Finite checked candidate improvement. No 4096 fit or universal lower bound; full soundness remains gated.',
              'worker_ref': 'b92323b', 'elf_sha256': sha(candidate), 'development': development,
              'native_commands': commands, 'command_count': len(commands),
              'seed_count_with_native_controls': 4, 'independent_vm_and_model_cases': len(development),
              'zero_seed_retired': development[0]['retired'], 'observed_range': [min(r['retired'] for r in development), max(r['retired'] for r in development)],
              'native_prover_sha256': sha(ROOT / 'target/release/magnetar-prove'),
              'native_verifier_sha256': sha(ROOT / 'target/release/magnetar-verify'),
              'preserved_worker_receipt_sha256': sha(base / 'checked/receipt.json'),
              'reference_modules': {p.name: sha(p) for p in (HERE / 'guest-ref').glob('*.py')},
              'argv': sys.argv, 'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
              'cpu_max': Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
              'memory_max': Path('/sys/fs/cgroup/memory.max').read_text().strip()}
    (destination / 'review.json').write_text(json.dumps(result, indent=2) + '\n')
    print('INDEPENDENT_GUEST_PARTIAL_REPLAY_PASS', len(development), 'reference cases;', len(commands), 'native commands;', development[0]['retired'], 'zero-seed retired')


if __name__ == '__main__':
    main()
