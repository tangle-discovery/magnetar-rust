#!/usr/bin/env python3
"""Compare unchanged guest outputs and retired counts with the independent Jolt tracer.

Build the documented ABI adapter against the pinned Jolt source first
(docs/reference-jolt-j.md; artifacts/root-j/jolt/abi.patch and magnetar_abi.rs).
This generates no Jolt proofs and introduces no dependency to Magnetar's build.

  python3 scripts/reference-jolt.py --jolt ../tools/jolt/target/release/examples/magnetar_abi \
      --guests all --fresh-seeds artifacts/verify-growth/references/seeds.json --out /tmp/jolt

--guests all adds every generated program under guests/fresh/*.elf to the 15
manifest guests; --fresh-seeds adds the named seeds of a JSON object to the four
boundary seeds (zero, all-ones, ascending, descending). Without --fresh-seeds the
seven retained seeds of artifacts/root-j/jolt/seeds.json are used, as before.

A generated program that dereferences a data address at or above 2^32 leaves the
domain the commission ABI defines; the check-style referee faults ("above 2^32")
and Jolt's adapter, whose sparse memory spans exactly the 2^32 ABI addresses,
stops with "Out of bounds memory access". Such a case is classified OUT-OF-ABI,
accepted only when both signals are present, and never counted EQUAL.
"""
import argparse
import datetime
import hashlib
import importlib.util
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / 'artifacts/reference-rv64i'
sys.path.insert(0, str(KIT))
sys.path.insert(0, str(ROOT / 'scripts/referee'))  # rvasm, imported by the referee
from qemu_abi import elf as parse_elf  # noqa: E402  (ELF segment parser only)

BOUNDARY_SEEDS = ["00" * 32, "ff" * 32, bytes(range(32)).hex(), bytes(reversed(range(32))).hex()]
ABOVE_2_32 = 'above 2^32'
JOLT_OOB = 'Out of bounds memory access'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def referee(vm_module, path, seed):
    _, entry, segs = parse_elf(path)
    try:
        vm = vm_module.VM(segs, entry, max_cycles=1 << 22)
        out = vm.run(seed)
        return {'output': out.hex(), 'cycles': vm.cycles}
    except Exception as e:
        return {'output': None, 'cycles': None, 'error': f'{type(e).__name__}: {e}'}


def validate(rows, guests, seeds):
    expected = {(g, s) for g in guests for s in seeds}
    if not expected or len(rows) != len(expected):
        raise ValueError('missing or duplicate cases')
    if {(r['guest'], r['seed_hex']) for r in rows} != expected:
        raise ValueError('case coverage mismatch')
    for row in rows:
        if row.get('out_of_abi'):
            if ABOVE_2_32 not in (row['referee'].get('error') or ''):
                raise ValueError('out-of-ABI row without the referee fault')
            if row['reference_exit'] == 0 or JOLT_OOB not in row['reference_stderr']:
                raise ValueError('out-of-ABI row without the Jolt out-of-bounds stop')
            if row.get('equal'):
                raise ValueError('out-of-ABI row typed equal')
            continue
        if row['reference_exit'] != 0 or row['native_exit'] != 0:
            raise ValueError('execution process failed')
        ref, nat = row['reference_output'], row['native_output']
        if not isinstance(ref, str) or bytes.fromhex(ref).hex() != ref:
            raise ValueError('malformed reference output')
        if ref != nat or row['referee']['output'] != ref:
            raise ValueError('output mismatch')
        a = re.fullmatch(r'JOLT_REFERENCE_RETIRED=(\d+)\s*', row['reference_stderr'])
        b = re.fullmatch(r'cycles: (\d+)\s*', row['native_stderr'])
        if not a or not b or a.group(1) != b.group(1) or int(a.group(1)) <= 0:
            raise ValueError('retired instruction count mismatch')
        if row['referee']['cycles'] != int(a.group(1)):
            raise ValueError('referee retired count mismatch')
        if not ref and int(a.group(1)) > 64:
            # a guest that emits nothing must be one of the tiny probes, not a truncated report
            raise ValueError('empty output from a non-trivial execution')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--jolt', type=Path, required=True, help='the built magnetar_abi tracer example')
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--seeds', type=Path, help='JSON list of seeds (legacy; default artifacts/root-j/jolt/seeds.json)')
    ap.add_argument('--fresh-seeds', type=Path, help='JSON object of named seeds added to the four boundary seeds')
    ap.add_argument('--guests', default='manifest', help="'manifest', 'all' (plus guests/fresh/*.elf) or a comma list")
    args = ap.parse_args()
    root = ROOT
    dest = args.out.resolve()
    dest.mkdir(parents=True, exist_ok=False)
    if args.fresh_seeds:
        fresh = json.loads(args.fresh_seeds.read_text())
        seeds = BOUNDARY_SEEDS + [fresh[k] for k in fresh]
        seed_names = ['zero', 'ones', 'ascending', 'descending'] + list(fresh)
    else:
        seedfile = args.seeds or root / 'artifacts/root-j/jolt/seeds.json'
        seeds = json.loads(seedfile.read_text())
        seed_names = [f'seed{i}' for i in range(len(seeds))]
    if len(set(seeds)) != len(seeds) or any(len(bytes.fromhex(x)) != 32 for x in seeds):
        raise ValueError('invalid or repeated seeds')
    manifest = json.loads((root / 'magnetar.json').read_text())
    guests = {name: root / rel for name, rel in manifest['guests'].items()}
    if args.guests == 'all':
        for p in sorted((root / 'guests/fresh').glob('*.elf')):
            guests[p.stem] = p
    elif args.guests != 'manifest':
        fresh_elfs = {p.stem: p for p in (root / 'guests/fresh').glob('*.elf')}
        guests = {n: guests.get(n) or fresh_elfs[n] for n in args.guests.split(',')}
    tool = args.jolt.resolve()
    native = root / 'target/release/rvrun'
    corrected = load_module('rvref_corrected', KIT / 'corrected/rvref.py')
    rows = []
    argv_example = {}  # one command template; every row substitutes its ELF and seed
    for name, elf in guests.items():
        for sn, seed in zip(seed_names, seeds):
            cmds = [[str(tool), str(elf), seed, '1048576'],
                    [str(native), str(elf), seed, '--cycles', '1048576']]
            outputs = []
            for label, cmd in zip(['jolt', 'native'], cmds):
                p = subprocess.run(cmd, text=True, capture_output=True, timeout=120)
                (dest / f'{name}-{sn}-{label}.stdout').write_text(p.stdout)
                (dest / f'{name}-{sn}-{label}.stderr').write_text(p.stderr)
                outputs.append(p)
            ref = referee(corrected, elf, bytes.fromhex(seed))
            if not argv_example:
                argv_example.update(reference_argv=cmds[0], native_argv=cmds[1])
            row = {'guest': name, 'elf': str(elf.relative_to(root)), 'elf_sha256': sha(elf),
                   'seed': sn, 'seed_hex': seed,
                   'reference_exit': outputs[0].returncode, 'native_exit': outputs[1].returncode,
                   'reference_output': outputs[0].stdout.strip(), 'native_output': outputs[1].stdout.strip(),
                   'reference_stderr': outputs[0].stderr[-300:], 'native_stderr': outputs[1].stderr[-300:],
                   'referee': ref}
            a = re.search(r'JOLT_REFERENCE_RETIRED=(\d+)', row['reference_stderr'])
            b = re.search(r'cycles: (\d+)', row['native_stderr'])
            row['reference_retired'] = int(a.group(1)) if a else None
            row['native_retired'] = int(b.group(1)) if b else None
            row['out_of_abi'] = ABOVE_2_32 in (ref.get('error') or '') and JOLT_OOB in row['reference_stderr']
            row['equal'] = (not row['out_of_abi'] and row['reference_exit'] == 0 and row['native_exit'] == 0
                            and row['reference_output'] == row['native_output'] == ref['output']
                            and row['reference_retired'] is not None
                            and row['reference_retired'] == row['native_retired'] == ref['cycles'])
            rows.append(row)
    status = 'PASS'
    try:
        validate(rows, list(guests), seeds)
    except ValueError as e:
        status = 'FAIL'
        print('JOLT_REFERENCE_VALIDATION_ERROR ' + str(e), flush=True)
    canaries = []
    if status == 'PASS':
        for name in ['changed-output', 'empty-output', 'missing-case', 'failed-reference',
                     'changed-retirement', 'nan-retirement', 'out-of-abi-typed']:
            bad = json.loads(json.dumps(rows))
            victim = next(r for r in bad if r['native_output'] and not r['out_of_abi'])
            if name == 'changed-output':
                victim['native_output'] = ('00' if victim['native_output'][:2] == 'ff' else 'ff') + victim['native_output'][2:]
            elif name == 'empty-output':
                victim['reference_output'] = victim['native_output'] = victim['referee']['output'] = ''
            elif name == 'missing-case':
                bad.pop()
            elif name == 'failed-reference':
                victim['reference_exit'] = 1
            elif name == 'changed-retirement':
                n = int(re.search(r'\d+', victim['reference_stderr']).group(0))
                victim['reference_stderr'] = f'JOLT_REFERENCE_RETIRED={n + 1}\n'
            elif name == 'nan-retirement':
                victim['reference_stderr'] = 'JOLT_REFERENCE_RETIRED=NaN'
            else:
                victim['out_of_abi'] = True
                victim['equal'] = False
            try:
                validate(bad, list(guests), seeds)
            except (ValueError, KeyError, TypeError):
                canaries.append({'name': name, 'rejected': True})
            else:
                raise ValueError('invalid report accepted: ' + name)
    receipt = {'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
               'host': platform.node(), 'nproc': os.cpu_count(),
               'jolt_source': '7a052796e37311205cfc0add809bc012c44baa02',
               'rustc': subprocess.run(['rustc', '--version'], capture_output=True, text=True).stdout.strip(),
               'magnetar_source': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip(),
               'seeds': dict(zip(seed_names, seeds)), 'argv_example': argv_example,
               'guests': {g: {'elf': str(p.relative_to(root)), 'sha256': sha(p)} for g, p in guests.items()},
               'rows': rows, 'calibration': canaries,
               'hashes': {'reference_executable': sha(tool), 'native_executable': sha(native),
                          'adapter': sha(root / 'artifacts/root-j/jolt/magnetar_abi.rs'),
                          'patch': sha(root / 'artifacts/root-j/jolt/abi.patch'),
                          'referee': sha(KIT / 'corrected/rvref.py'), 'script': sha(Path(__file__))},
               'scope': 'Output and retired-instruction agreement for the same guest ELFs/inputs. Jolt instruction operations are unchanged; memory map, ELF loading and ECALL ABI are explicit adapter code. No Jolt proofs, proof-security, strict4096 fit or full ISA-equivalence claim.'}
    listing = ''.join(f'{sha(p)}  {p.name}\n' for p in sorted(dest.iterdir()) if p.is_file())
    (dest / 'SHA256SUMS').write_text(listing)
    receipt['artifacts'] = {'files': listing.count('\n'), 'SHA256SUMS_sha256': hashlib.sha256(listing.encode()).hexdigest()}
    (dest / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    equal = sum(1 for r in rows if r['equal'])
    oob = sum(1 for r in rows if r['out_of_abi'])
    print(f'JOLT_REFERENCE_{status} guests={len(guests)} seeds={len(seeds)} cases={len(rows)} equal={equal} '
          f'out_of_abi={oob} calibration={len(canaries)}')
    return 0 if status == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
