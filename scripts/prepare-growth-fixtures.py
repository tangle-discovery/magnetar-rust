#!/usr/bin/env python3
"""Generate the inherited ALU-loop family's native growth fixtures.

Diagnostic baseline while soundness/semantic gates are open. The three ELF
hashes expose their different compile-time loop counts; input stays identical.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--timeout', type=int, default=1800)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    dest = args.out.resolve()
    dest.mkdir(parents=True, exist_ok=False)
    target = Path(os.environ.get('CARGO_TARGET_DIR', root / 'target')).resolve()
    bins = target / 'release'
    seed = bytes.fromhex('c8b59506d55185f43f8e46451f43e8adbf4439df7102a668a35f37edbc6af222')
    cases = {}
    receipt = {'status': 'pending', 'scope': 'unsafe baseline diagnostic, not certified120-bit performance',
               'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip(),
               'seed_hex': seed.hex(), 'commands': [], 'completed': []}

    def save():
        (dest / 'preparation.json').write_text(json.dumps(receipt, indent=2) + '\n')

    try:
        for power in [12, 14, 20]:
            d = dest / f'e{power}'
            d.mkdir()
            (d / 'seed.bin').write_bytes(seed)
            elf = root / f'guests/scale/bin/fibonacci-scale.e{power}.elf'
            receipt.setdefault('elf_sha256', {})[str(power)] = hashlib.sha256(elf.read_bytes()).hexdigest()
            specs = {'program': str(elf), 'seed': str(d / 'seed.bin'), 'vk': str(d / 'vk.bin'),
                     'proof': str(d / 'proof.bin'), 'public': str(d / 'public.json')}
            commands = [[str(bins / 'magnetar-preprocess'), '--program', str(elf), '--vk', specs['vk']],
                        ['python3', str(root / 'scripts/peak_rss.py'), str(bins / 'magnetar-prove'),
                         '--program', str(elf), '--input', specs['seed'], '--cycles', str(1 << power),
                         '--proof', specs['proof'], '--public', specs['public']]]
            for i, argv in enumerate(commands):
                with (d / f'command-{i}.log').open('w') as log:
                    result = subprocess.run(argv, cwd=root, stdout=log, stderr=subprocess.STDOUT,
                                            timeout=args.timeout)
                receipt['commands'].append({'power': power, 'argv': argv, 'exit': result.returncode})
                save()
                if result.returncode != 0:
                    raise RuntimeError(f'fixture e{power} command{i} failed')
            cases[str(power)] = specs
            (dest / 'cases.json').write_text(json.dumps(cases, indent=2) + '\n')
            receipt['completed'].append(power)
            save()
            print(f'GROWTH_FIXTURE e{power} completed', flush=True)
        receipt['status'] = 'completed'
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        receipt.update(status='UNKNOWN', error=str(error))
        raise
    finally:
        save()


if __name__ == '__main__':
    main()
