#!/usr/bin/env python3
"""Matched small-native tape codec accounting; no scale prove or security claim."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import subprocess
import time

FROZEN = 'd9b1c2da27981f02695e9c9203371f27660f2082'
BASE = 'f1b9fcf3122136e84f94ad21f80607b042316412'
AFTER = 'e87e637'
PREFIX = 'artifacts/prover-rate/b/profile/'
AFTER_PREFIX = 'artifacts/proof-size/b/tape/checked/current-binding/'

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo', type=Path, default=Path('repo'))
    ap.add_argument('--ledger-dir', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    root, out = args.repo.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    def git(*a):
        return subprocess.check_output(['git', '-C', str(root), *a])
    def blob(commit, path):
        return git('show', commit + ':' + path)
    def sha(data):
        return hashlib.sha256(data).hexdigest()
    frozen = json.loads(blob(FROZEN, PREFIX + 'frozen.json'))
    assert frozen['baseline_source'] == BASE
    tree = git('rev-parse', BASE + ':crates').decode().strip()
    assert tree == frozen['baseline_crates_tree'] == frozen['actual_crates_tree']
    assert git('rev-parse', FROZEN + ':crates').decode().strip() == tree
    bin_dir = out / 'bin'
    bin_dir.mkdir()
    bins = {}
    for row in frozen['binaries']:
        name = Path(row['path']).name
        raw = blob(FROZEN, PREFIX + 'bin/' + name)
        assert sha(raw) == row['sha256'] and len(raw) == row['bytes']
        dest = bin_dir / name
        dest.write_bytes(raw)
        dest.chmod(0o755)
        bins[name] = row['sha256']
    before, after = out / 'before', out / 'after'
    before.mkdir(); after.mkdir()
    for name in ['proof.bin', 'vk.bin', 'public.json', 'input.bin', 'receipt.json']:
        (after / name).write_bytes(blob(AFTER, AFTER_PREFIX + name))
    receipt = json.loads((after / 'receipt.json').read_text())
    for name in ['proof.bin', 'vk.bin', 'public.json', 'input.bin']:
        assert sha((after / name).read_bytes()) == receipt['hashes'][name]
    elf = blob(BASE, 'guests/fibonacci.elf')
    assert elf == blob(AFTER, 'guests/fibonacci.elf')
    (out / 'guest.elf').write_bytes(elf)
    (before / 'input.bin').write_bytes((after / 'input.bin').read_bytes())
    assert len((before / 'input.bin').read_bytes()) == 32
    assert (before / 'input.bin').read_bytes().hex() == receipt['input_hex']
    commands = []
    def run(label, command, expected=0):
        started = time.monotonic()
        result = subprocess.run(command, capture_output=True, text=True)
        (out / (label + '.log')).write_text(result.stdout + result.stderr)
        commands.append({'label': label, 'argv': command, 'exit': result.returncode,
                         'wall_seconds': time.monotonic() - started})
        assert result.returncode == expected, (label, result.returncode, result.stderr)
    run('preprocess', [str(bin_dir/'magnetar-preprocess'), '--program', str(out/'guest.elf'), '--vk', str(before/'vk.bin')])
    run('small-prove', [str(bin_dir/'magnetar-prove'), '--program', str(out/'guest.elf'), '--input', str(before/'input.bin'), '--cycles', '8192', '--proof', str(before/'proof.bin'), '--public', str(before/'public.json')])
    verify = [str(bin_dir/'magnetar-verify'), '--vk', str(before/'vk.bin'), '--cycles', '8192', '--proof', str(before/'proof.bin'), '--public', str(before/'public.json')]
    run('before-honest', verify)
    changed = bytearray((before/'proof.bin').read_bytes()); changed[-1] ^= 1
    (before/'changed.bin').write_bytes(changed)
    reject = verify.copy(); reject[reject.index('--proof')+1] = str(before/'changed.bin')
    run('before-changed', reject, 1)
    assert (before/'vk.bin').read_bytes() == (after/'vk.bin').read_bytes()
    assert json.loads((before/'public.json').read_text()) == json.loads((after/'public.json').read_text())
    source = blob(AFTER, 'crates/mprove/src/memstages.rs').decode()
    assert 'pub d4: F256' in source
    assert 'put_field256(&mut b, p.d4)' in source
    assert 'let d4 = sr.field256()' in source
    assert blob(AFTER, 'crates/mprove/src/c3.rs') == blob(BASE, 'crates/mprove/src/c3.rs')
    spec = importlib.util.spec_from_file_location('matched_ledger', args.ledger_dir.resolve()/'ledger.py')
    ledger = importlib.util.module_from_spec(spec); spec.loader.exec_module(ledger)
    first = ledger.inspect(before/'proof.bin', before/'vk.bin')
    first_cal = ledger.controls(before/'proof.bin', before/'vk.bin', False, first)
    original = ledger.codec.sc_list
    def field256_tape(cursor, tape=False):
        if tape:
            cursor.f(width=32)
        return original(cursor, False)
    ledger.codec.sc_list = field256_tape
    second = ledger.inspect(after/'proof.bin', after/'vk.bin')
    second_cal = ledger.controls(after/'proof.bin', after/'vk.bin', False, second)
    try:
        ledger.inspect(before/'proof.bin', before/'vk.bin')
    except (AssertionError, ValueError, IndexError):
        wrong_source_rejected = True
    else:
        raise AssertionError('old-width tape was accepted with F256 source codec')
    for folder, value, cal in [(before, first, first_cal), (after, second, second_cal)]:
        (folder/'ledger.json').write_text(json.dumps(value, separators=(',', ':'))+'\n')
        (folder/'calibration.json').write_text(json.dumps(cal, indent=2)+'\n')
    delta = []
    for a, b in zip(first['sections'], second['sections']):
        assert a['name'] == b['name']
        delta.append({'stage': a['name'], 'before': a['bytes'], 'after': b['bytes'],
                      'delta': b['bytes']-a['bytes'], 'before_codec': a['codec_counts'], 'after_codec': b['codec_counts']})
    assert len(first['sections']) == len(second['sections'])
    assert second['total_bytes'] - first['total_bytes'] == 16
    assert all(d['delta'] == (16 if d['stage']=='tape' else 0) for d in delta)
    result = {'kind': 'matched-small-native-diagnostic', 'before_source': BASE,
              'before_frozen_artifact': FROZEN, 'after_source': git('rev-parse', AFTER).decode().strip(),
              'after_original_receipt_source': receipt['source_commit'],
              'after_c3_domain_integration': False, 'current_e20_bytes': 'UNKNOWN',
              'established_bits': 0, 'target_bits': 120, 'before_native_binaries': bins,
              'after_native_binaries': {k:v for k,v in receipt['hashes'].items() if k.startswith('magnetar-')},
              'elf_sha256': sha(elf), 'input_sha256': sha((before/'input.bin').read_bytes()),
              'input_hex': receipt['input_hex'], 'requested_cycles': 8192,
              'before_proof_bytes': first['total_bytes'], 'after_proof_bytes': second['total_bytes'],
              'before_proof_sha256': first['proof_sha256'], 'after_proof_sha256': second['proof_sha256'],
              'before_padded_rows': first['padded_rows'], 'after_padded_rows': second['padded_rows'],
              'before_retired': first['retired_rv64i'], 'after_retired': second['retired_rv64i'],
              'before_spans': first['span_count'], 'after_spans': second['span_count'],
              'codec_controls_before': first_cal, 'codec_controls_after': second_cal,
              'wrong_source_codec_rejected': wrong_source_rejected, 'stages': delta,
              'commands': commands, 'before_host': {'hostname': platform.node(), 'platform': platform.platform(),
              'cpu_max': Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
              'memory_max': Path('/sys/fs/cgroup/memory.max').read_text().strip()},
              'after_hardware_receipt': 'artifacts/proof-size/b/tape/receipt.json at '+AFTER,
              'scope': 'Serialization cost on matched small statement only. Reused decoder plus explicit source-selected D4 width; no performance or security gain.'}
    (out/'receipt.json').write_text(json.dumps(result, indent=2)+'\n')
    print('MATCHED_TAPE_LEDGER_PASS before='+str(first['total_bytes'])+' after='+str(second['total_bytes'])+' delta=16; current_e20=UNKNOWN; established0')

if __name__ == '__main__':
    main()
