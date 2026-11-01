#!/usr/bin/env python3
"""Recheck native byte inventories from file slices, then run rejection controls.

Run from repo: python3 benches/proof-size-e/account.py --directory DIR
  --program guests/scale/bin/fibonacci-scale.e16.elf --source COMMIT
  --cross-program guests/committed/hot-cell-increment.elf --out RESULT.json
The result is a diagnostic; established whole-system security remains zero.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def audit(report, proof, key, public):
    require(report['status'] == 'NATIVE_BYTE_CONSERVATION_PASS', 'native status')
    for prefix, raw in [('proof', proof), ('key', key), ('public', public)]:
        require(type(report[prefix + '_bytes']) is int and report[prefix + '_bytes'] == len(raw), prefix + ' length')
        require(report[prefix + '_sha256'] == sha(raw), prefix + ' digest')
    require(proof[:8] == b'MAGP\x01\0\0\0' and len(key) == 155, 'version/key size')
    names = ['requested_cycles', 'VS', 'registers', 'RAM', 'tape', 'scan',
             'state', 'shift', 'store', 'Shout', 'Mosaic']
    sections = report['sections']
    require([r['name'] for r in sections] == names, 'complete section inventory')
    pos = 16
    for r in sections:
        size, = struct.unpack_from('<I', proof, pos)
        pos += 4
        require(type(r['bytes']) is int and r['bytes'] == size and r['offset'] == pos, 'section range')
        require(r['sha256'] == sha(proof[pos:pos + size]), 'section digest')
        pos += size
    require(pos == len(proof) == sum(r['bytes'] for r in sections) + 60, 'outer conservation')
    require(report['framing_bytes'] == 60, 'framing')
    spans = report['mosaic_spans']
    pos = sections[-1]['offset']
    require(len({r['name'] for r in spans}) == len(spans), 'duplicate span')
    for r in spans:
        require(type(r['bytes']) is int and r['bytes'] >= 0 and r['offset'] == pos, 'contiguous Mosaic inventory')
        require(r['sha256'] == sha(proof[pos:pos + r['bytes']]), 'Mosaic span digest')
        pos += r['bytes']
    require(pos == len(proof), 'Mosaic conservation')
    by_name = {r['name']: r for r in spans}
    for name in ['cm_G', 'C3_PCS_version', 'joint_version', 'joint_folded_root',
                 'joint_sumcheck', 'joint_terminal_value', 'terminal.sumcheck',
                 'terminal.recursive_roots', 'terminal.disclosed_bottom_oracle', 'terminal.w']:
        require(name in by_name, 'missing mandatory span ' + name)
    require(by_name['terminal.disclosed_bottom_oracle']['bytes'] >= 32, 'missing bottom oracle')
    require(by_name['terminal.w']['bytes'] == 32, 'terminal scalar size')
    require({r['name'] for r in report['codewords']} == {'G', 'ROM', 'RAM0', 'terminal'}, 'complete oracle list')
    for r in report['codewords']:
        require(type(r['mu']) is int and type(r['nu']) is int and 0 <= r['mu'] <= 36 and 0 <= r['nu'] <= 36, 'codeword shape')
        rows, cols = 1 << (r['mu'] + 3), 1 << (r['nu'] + (r['level'] != 0))
        queries = min(149, rows)
        require(r['encoded_rows'] == rows and r['columns_f128'] == cols, 'codeword geometry')
        require(r['encoded_codeword_bytes'] == rows * cols * 16, 'all encoded codeword bytes')
        require(r['transmitted_rows'] == queries and r['transmitted_row_bytes'] == queries * cols * 16, 'all queried rows')
        require(r['transmitted_path_bytes'] == queries * (r['mu'] + 3) * 32, 'all paths')
    require(report['established_system_bits'] == 0, 'conditional scope')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--directory', type=Path, required=True)
    ap.add_argument('--program', type=Path, required=True)
    ap.add_argument('--source', required=True)
    ap.add_argument('--cross-program', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--bin-dir', type=Path, default=Path('target/release'))
    args = ap.parse_args()
    d, binaries = args.directory.resolve(), args.bin_dir.resolve()
    proof, key, public = [(d / f).read_bytes() for f in ['proof.bin', 'vk.bin', 'public.json']]
    command = [str(binaries / 'examples/proof_anatomy_e'), str(d / 'vk.bin'),
               str(d / 'proof.bin'), str(d / 'public.json')]
    native = subprocess.run(command, capture_output=True, text=True)
    require(native.returncode == 0, native.stderr)
    report = json.loads(native.stdout)
    audit(report, proof, key, public)
    # A report checker must reject plausible incomplete, nonnumeric and forged
    # inventories, including a retained total with an omitted terminal range.
    controls = []
    for name, change in [
        ('missing_terminal', lambda x: x['mosaic_spans'].pop(-2)),
        ('missing_section', lambda x: x['sections'].pop(4)),
        ('nan_length', lambda x: x.update(proof_bytes=float('nan'))),
        ('forged_digest', lambda x: x['mosaic_spans'][0].update(sha256='0' * 64)),
        ('missing_codeword', lambda x: x['codewords'].pop(0)),
        ('truncated_inventory', lambda x: x['mosaic_spans'].pop()),
    ]:
        bad = copy.deepcopy(report)
        change(bad)
        try:
            audit(bad, proof, key, public)
        except (ValueError, KeyError, TypeError, struct.error):
            controls.append(name)
        else:
            raise ValueError('degraded report accepted: ' + name)
    cross_vk = d / 'cross-vk.bin'
    preprocess = [str(binaries / 'magnetar-preprocess'), '--program', str(args.cross_program.resolve()), '--vk', str(cross_vk)]
    cross = subprocess.run(preprocess, capture_output=True, text=True)
    require(cross.returncode == 0 and cross_vk.read_bytes() != key, 'independent program key')
    modified = d / 'modified-proof.bin'
    data = bytearray(proof)
    data[len(data) // 2] ^= 1
    modified.write_bytes(data)
    terminal = d / 'modified-terminal.bin'
    data = bytearray(proof)
    point = next(r['offset'] for r in report['mosaic_spans'] if r['name'] == 'terminal.disclosed_bottom_oracle')
    data[point] ^= 1
    terminal.write_bytes(data)
    wrong_public = d / 'modified-public.json'
    obj = json.loads(public)
    obj['output'] = ('01' if obj['output'][:2] != '01' else '00') + obj['output'][2:]
    wrong_public.write_text(json.dumps(obj) + '\n')
    cycles = report['requested_cycles']
    rows = [('honest', d / 'proof.bin', d / 'vk.bin', d / 'public.json', cycles, True),
            ('modified-proof', modified, d / 'vk.bin', d / 'public.json', cycles, False),
            ('modified-terminal', terminal, d / 'vk.bin', d / 'public.json', cycles, False),
            ('modified-output', d / 'proof.bin', d / 'vk.bin', wrong_public, cycles, False),
            ('different-key', d / 'proof.bin', cross_vk, d / 'public.json', cycles, False),
            ('different-request', d / 'proof.bin', d / 'vk.bin', d / 'public.json', cycles - 1, False)]
    native_checks = []
    for name, pp, kk, jj, n, accept in rows:
        argv = [str(binaries / 'magnetar-verify'), '--vk', str(kk), '--cycles', str(n), '--proof', str(pp), '--public', str(jj)]
        run = subprocess.run(argv, capture_output=True, text=True, cwd=d)
        (d / (name + '.log')).write_text(run.stdout + run.stderr)
        require(run.returncode == 0 if accept else run.returncode > 0, name + ' unexpected exit ' + str(run.returncode))
        native_checks.append(dict(name=name, argv=argv, exit_code=run.returncode))
    root = Path(__file__).resolve().parents[2]
    git = lambda *a: subprocess.check_output(['git', '-C', str(root), *a], text=True).strip()
    source = git('rev-parse', args.source)
    report['identity'] = dict(source=source, crates_tree=git('rev-parse', source + ':crates'),
        measurement_head=git('rev-parse', 'HEAD'), program_sha256=sha(args.program.read_bytes()),
        input_sha256=sha((d / 'input.bin').read_bytes()), hostname=platform.node(),
        kernel=platform.release(), affinity=sorted(os.sched_getaffinity(0)),
        binary_sha256={p.name: sha(p.read_bytes()) for p in [binaries / 'magnetar-prove', binaries / 'magnetar-verify', binaries / 'magnetar-preprocess', binaries / 'examples/proof_anatomy_e']},
        cpu_model=next((s.split(':', 1)[1].strip() for s in Path('/proc/cpuinfo').read_text().splitlines() if s.startswith('model name')), 'UNKNOWN'))
    report['calibration_rejections'] = controls
    report['native_checks'] = native_checks
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, allow_nan=False) + '\n')
    print('PROOF_SIZE_E_ACCOUNTING_PASS', json.dumps(dict(proof_bytes=len(proof),
        mosaic_bytes=report['sections'][-1]['bytes'], native_checks=len(native_checks), rejected_degraded_reports=len(controls))))


if __name__ == '__main__':
    main()
