#!/usr/bin/env python3
"""Compare unchanged delivered guest outputs with the independent Jolt tracer.

Build the documented ABI adapter against the pinned Jolt source first. This
does not generate Jolt proofs and introduces no dependency to Magnetar's build.
"""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import platform
import re
import subprocess


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate(rows, guests, seeds):
    expected = {(g, s) for g in guests for s in seeds}
    if not expected or len(rows) != len(expected):
        raise ValueError('missing or duplicate cases')
    if {(r['guest'], r['seed_hex']) for r in rows} != expected:
        raise ValueError('case coverage mismatch')
    for row in rows:
        if row['reference_exit'] != 0 or row['native_exit'] != 0:
            raise ValueError('execution process failed')
        if not bytes.fromhex(row['reference_output']):
            raise ValueError('empty guest output')
        if row['reference_output'] != row['native_output']:
            raise ValueError('output mismatch')
        a = re.fullmatch(r'JOLT_REFERENCE_RETIRED=(\d+)\s*', row['reference_stderr'])
        b = re.fullmatch(r'cycles: (\d+)\s*', row['native_stderr'])
        if not a or not b or a.group(1) != b.group(1):
            raise ValueError('retired instruction count mismatch')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--jolt', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--seeds', type=Path)
    args = ap.parse_args()
    root = Path(__file__).resolve().parents[1]
    dest = args.out.resolve()
    dest.mkdir(parents=True, exist_ok=False)
    seedfile = args.seeds or root / 'artifacts/root-j/jolt/seeds.json'
    seeds = json.loads(seedfile.read_text())
    if len(set(seeds)) != len(seeds) or any(len(bytes.fromhex(x)) != 32 for x in seeds):
        raise ValueError('invalid or repeated seeds')
    manifest = json.loads((root / 'magnetar.json').read_text())
    tool = args.jolt.resolve()
    native = root / 'target/release/rvrun'
    rows = []
    for name, elf in manifest['guests'].items():
        for i, seed in enumerate(seeds):
            cmds = [[str(tool), str(root / elf), seed, '1048576'],
                    [str(native), str(root / elf), seed, '--cycles', '1048576']]
            outputs = []
            for label, cmd in zip(['jolt', 'native'], cmds):
                p = subprocess.run(cmd, text=True, capture_output=True, timeout=30)
                (dest / f'{name}-{i}-{label}.stdout').write_text(p.stdout)
                (dest / f'{name}-{i}-{label}.stderr').write_text(p.stderr)
                outputs.append(p)
            rows.append({'guest': name, 'elf_sha256': sha(root / elf), 'seed_hex': seed,
                         'reference_argv': cmds[0], 'native_argv': cmds[1],
                         'reference_exit': outputs[0].returncode, 'native_exit': outputs[1].returncode,
                         'reference_output': outputs[0].stdout.strip(), 'native_output': outputs[1].stdout.strip(),
                         'reference_stderr': outputs[0].stderr, 'native_stderr': outputs[1].stderr})
    validate(rows, manifest['guests'], seeds)
    canaries = []
    for name in ['changed-output', 'empty-output', 'missing-case', 'failed-reference', 'changed-retirement']:
        bad = json.loads(json.dumps(rows))
        if name == 'changed-output':
            bad[0]['native_output'] = 'ff' + bad[0]['native_output'][2:]
        elif name == 'empty-output':
            bad[0]['reference_output'] = bad[0]['native_output'] = ''
        elif name == 'missing-case':
            bad.pop()
        elif name == 'failed-reference':
            bad[0]['reference_exit'] = 1
        else:
            bad[0]['reference_stderr'] = 'JOLT_REFERENCE_RETIRED=NaN'
        try:
            validate(bad, manifest['guests'], seeds)
        except (ValueError, KeyError, TypeError):
            canaries.append({'name': name, 'rejected': True})
        else:
            raise ValueError('invalid report accepted: ' + name)
    receipt = {'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
               'host': platform.node(), 'jolt_source': '7a052796e37311205cfc0add809bc012c44baa02',
               'magnetar_source': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip(),
               'seeds': seeds, 'rows': rows, 'calibration': canaries,
               'hashes': {'reference_executable': sha(tool), 'native_executable': sha(native),
                          'adapter': sha(root / 'artifacts/root-j/jolt/magnetar_abi.rs'),
                          'patch': sha(root / 'artifacts/root-j/jolt/abi.patch'), 'script': sha(Path(__file__))},
               'scope': 'Output and retired-instruction agreement for the same guest ELFs/inputs. Jolt instruction operations are unchanged; memory map, ELF loading and ECALL ABI are explicit adapter code. No Jolt proofs, proof-security, strict4096 fit or full ISA-equivalence claim.'}
    receipt['artifacts'] = {p.name: sha(p) for p in dest.iterdir() if p.is_file()}
    (dest / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(f'JOLT_REFERENCE_PASS guests={len(manifest["guests"])} seeds={len(seeds)} cases={len(rows)} calibration={len(canaries)}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
