#!/usr/bin/env python3
"""Execute identical immutable ELFs/seeds on frozen rvref and official QEMU."""
import argparse
import json
from pathlib import Path
import sys
import traceback

from qemu_abi import HERE, elf, execute, sha, engine_env, engine_path

sys.path.insert(0, str(HERE / 'frozen'))
sys.path.insert(0, str(HERE / 'corrected'))
from rvref import VM
from models import MODELS


def token_model(name, s):
    vals = [int.from_bytes(s[i:] + s[:i], 'little') for i in (0, 8, 16, 24)]
    sender, to, amount, allowance = vals
    limit = 1 << 256
    enc = lambda v: v.to_bytes(32, 'little')
    if name == 'erc20-mixed-block':
        mask = 0
        for i in range(8):
            a, b, n = i % 4, (i+1) % 4, s[i]
            if vals[a] >= n and vals[b] + n < limit:
                vals[a] -= n
                vals[b] += n
                mask |= 1 << i
        return mask.to_bytes(8, 'little') + b''.join(map(enc, vals))
    ok = sender >= amount
    if name != 'evm-erc20-transfer':
        ok &= to + amount < limit
    if name == 'erc20-transfer-from':
        ok &= allowance >= amount
    if ok:
        sender -= amount
        to = (to + amount) % limit
        allowance -= amount
    out = int(ok).to_bytes(8, 'little') + enc(sender) + enc(to)
    if name == 'erc20-transfer-from':
        out += enc(allowance)
    return out


def main():
    import subprocess
    p = argparse.ArgumentParser()
    p.add_argument('--out', default='run')
    p.add_argument('--only')
    p.add_argument('--incumbent', action='store_true', help='reproduce baseline referee defects')
    args = p.parse_args()
    vm_class = VM
    if args.incumbent:
        import importlib.util
        spec = importlib.util.spec_from_file_location('incumbent_rvref', HERE/'frozen/rvref.py')
        incumbent = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(incumbent)
        vm_class = incumbent.VM
    outdir = HERE / args.out
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / 'logs').mkdir(exist_ok=True)
    fixtures = json.loads((HERE / 'fixtures.json').read_text())
    seeds = json.loads((HERE / 'seeds.json').read_text())
    version = subprocess.check_output([str(engine_path()), '--version'], env=engine_env()).decode().splitlines()[0]
    results = []
    print('guest | elf_sha256 | seed_hex | reference_engine | expected_hex | observed_hex | pass', flush=True)
    for name, item in fixtures.items():
        if args.only and name != args.only:
            continue
        image = bytes.fromhex(item['elf_hex'])
        assert sha(image) == item['elf_sha256']
        # The materialized file is exactly the delivered ELF, never relinked.
        path = outdir / (name + '.elf')
        path.write_bytes(image)
        _, entry, segs = elf(path)
        for sn, sh in seeds.items():
            seed = bytes.fromhex(sh)
            row = dict(guest=name, elf_sha256=sha(image), seed_hex=sh, reference_engine=version,
                       expected_hex=None, observed_hex=None, pass_=False)
            try:
                expected = None
                try:
                    vm = vm_class(segs, entry, max_cycles=1 << 22)
                    expected = vm.run(seed)
                    row['python_cycles'] = vm.cycles
                    row['expected_hex'] = expected.hex()
                except Exception:
                    row['python_error'] = traceback.format_exc()
                if name in MODELS:
                    model = MODELS[name](seed)
                else:
                    model = token_model(name, seed)
                row['model_hex'] = model.hex()
                observed, ecalls = execute(path, seed, outdir / 'logs' / f'{name}.{sn}.jsonl')
                row['observed_hex'] = observed.hex()
                row['qemu_ecalls'] = ecalls
                row['pass_'] = expected == observed == model
            except Exception:
                row['error'] = traceback.format_exc()
            results.append(row)
            print(' | '.join(str(row[k]) for k in ('guest', 'elf_sha256', 'seed_hex', 'reference_engine',
                                                   'expected_hex', 'observed_hex', 'pass_')), flush=True)
    (outdir / 'results.json').write_text(json.dumps(results, indent=2) + '\n')
    bad = [r for r in results if not r['pass_']]
    print(f'RV64I_REFERENCE {len(results)-len(bad)}/{len(results)} PASS; {len(bad)} failures', flush=True)
    return bool(bad)


if __name__ == '__main__':
    sys.exit(main())
