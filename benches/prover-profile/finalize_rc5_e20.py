#!/usr/bin/env python3
"""Reconcile the transported RC5 receipt and run fresh program-free controls."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[2]
SOURCE = '2b2a908759c1c9e8cad31d8b4a48e024160504ca'

def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def read(p): return json.loads(p.read_text())

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--artifacts', type=Path, required=True)
    ap.add_argument('--source-root', type=Path, required=True)
    ap.add_argument('--codec-controls', type=Path, required=True)
    args = ap.parse_args()
    out, source, codec = args.artifacts.resolve(), args.source_root.resolve(), args.codec_controls.resolve()
    run = out / 'run'
    freeze = read(out / 'bundle/freeze.json')
    manifest = read(out / 'transport/packed-release-manifest.json')
    assert freeze['source_commit'] == manifest['source_commit'] == SOURCE
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=source, text=True).strip() == SOURCE
    assert subprocess.check_output(['git', 'rev-parse', 'HEAD:crates'], cwd=source, text=True).strip() == freeze['crates_tree']
    for name, expected in freeze['source_files'].items():
        assert sha(source / name) == expected, name
    for name, expected in freeze['frozen_binaries'].items():
        assert sha(run / 'frozen-bin' / name) == sha(out / 'bundle/frozen-bin' / name) == expected
    assert sha(out / 'transport/packed-release.tar.xz') == manifest['archive_sha256']
    meta, final, trace = [read(run / p) for p in ['native/meta.json', 'native/final.json', 'trace.json']]
    assert meta['binary']['sha256'] == manifest['frozen_binaries']['magnetar-prove']
    assert meta['source'] == SOURCE and final['complete'] is True and final['exit_code'] == 0
    ruler_spec = importlib.util.spec_from_file_location('ruler', source / 'benches/prover-profile/reconcile_j.py')
    ruler = importlib.util.module_from_spec(ruler_spec); ruler_spec.loader.exec_module(ruler)
    lines = lambda p: [json.loads(x) for x in (run / p).read_text().splitlines()]
    stage = ruler.reconcile(meta, final, lines('native/events.jsonl'), lines('native/samples.jsonl'), trace, SOURCE, 20, 'totalpcs-v5')
    assert stage == read(run / 'stages.json')
    assert trace['records'] == 1048576 and trace['retired_rv64i'] == 732652 and trace['halted_rows'] == 315924
    raw = (run / 'proof.bin').read_bytes(); assert raw[:4] == b'MAGP'
    assert struct.unpack_from('<II', raw, 8) == (20, 732652)
    pos, sections = 16, []
    for name in ['request', 'VS', 'registers', 'RAM', 'tape', 'scan', 'state', 'shift', 'store', 'Shout', 'Mosaic']:
        n, = struct.unpack_from('<I', raw, pos); pos += 4
        sections.append({'name': name, 'offset': pos, 'bytes': n}); pos += n
        assert pos <= len(raw)
    assert pos == len(raw) == 60 + sum(s['bytes'] for s in sections)
    public = read(run / 'public.json')
    assert public['input'] == manifest['input_hex'] and public['program'] == manifest['elf_sha256']
    assert public['output'] == trace['output']
    iterations = int([x.split(',')[2] for x in (source / 'guests/scale/calib.csv').read_text().splitlines() if x.startswith('fibonacci-scale,20,')][-1])
    seed = bytes.fromhex(public['input']); x, y = int.from_bytes(seed[8:16], 'little'), int.from_bytes(seed[16:24], 'little')
    for _ in range(iterations): x, y = y, (x + y) & ((1 << 64) - 1)
    assert x.to_bytes(8, 'little').hex() == public['output']
    d = out / 'fresh-controls'; d.mkdir(exist_ok=True)
    checks = []
    def command(argv, name, expected=0, cwd=d):
        argv = list(map(str, argv))
        p = subprocess.run(argv, cwd=cwd, capture_output=True, text=True)
        (d / (name + '.log')).write_text(p.stdout + p.stderr)
        assert p.returncode == expected, (name, p.returncode, p.stderr)
        checks.append({'name': name, 'argv': argv, 'exit_code': p.returncode})
        return p.stdout + p.stderr
    for name in ['proof.bin', 'vk.bin', 'public.json']: shutil.copyfile(run / name, d / name)
    assert (d / 'vk.bin').stat().st_size == 155
    verifier = run / 'frozen-bin/magnetar-verify'
    base = [verifier, '--vk', d / 'vk.bin', '--cycles', '1048576', '--proof', d / 'proof.bin', '--public', d / 'public.json']
    assert ' ACCEPT' in command(base, 'honest')
    geometry = json.loads(command([codec, d / 'vk.bin', d / 'proof.bin', d / 'public.json', d], 'geometry'))
    assert geometry['protocol'] == 'totalpcs-v5' and geometry['log_t'] == 20
    data = bytearray(raw); data[len(data)//2] ^= 1; (d / 'byteflip.bin').write_bytes(data)
    for key, label in [('output', 'changed-output'), ('input', 'changed-input')]:
        changed = dict(public); b = bytearray.fromhex(changed[key]); b[0] ^= 1; changed[key] = b.hex()
        (d / (label + '.json')).write_text(json.dumps(changed) + '\n')
    command([run / 'frozen-bin/magnetar-preprocess', '--program', source / 'guests/scale/bin/fibonacci-scale.e12.elf', '--vk', d / 'cross-key.bin'], 'cross-key-preprocess')
    for label, flag, value in [('byteflip', '--proof', d / 'byteflip.bin'),
                              ('changed-output', '--public', d / 'changed-output.json'),
                              ('changed-input', '--public', d / 'changed-input.json'),
                              ('changed-request', '--cycles', '1048575'),
                              ('cross-key', '--vk', d / 'cross-key.bin')] + [
                                  (name, '--proof', d / (name + '.bin')) for name in ['source-G', 'source-ROM', 'source-RAM0', 'shared-terminal']]:
        argv = base.copy(); argv[argv.index(flag) + 1] = value
        if label.startswith('source-') or label == 'shared-terminal':
            altered = Path(value).read_bytes()
            assert len(altered) == len(raw)
            assert sum(a != b for a, b in zip(raw, altered)) == 1
        assert 'magnetar-verify: REJECT' in command(argv, label, 1)
    receipt = {'status': 'RC5_EXACT_E20_NATIVE_AND_FRESH_NINE_REJECTIONS_PASS',
               'source': SOURCE, 'crates_tree': freeze['crates_tree'], 'binary_sha256': sha(run / 'frozen-bin/magnetar-prove'),
               'proof_sha256': sha(run / 'proof.bin'), 'proof_bytes': len(raw), 'vk_bytes': 155,
               'native': final, 'trace': trace, 'scalar_fibonacci_iterations': iterations,
               'framing_bytes': 60, 'sections': sections, 'geometry': geometry,
               'controls': checks, 'source_files_checked': len(freeze['source_files']),
               'codec_control_source_sha256': sha(ROOT / 'benches/prover-profile/joint_profile_controls.rs'),
               'codec_control_binary_sha256': sha(codec),
               'verifier_scope': 'No guest input or program argument. Working directory contains key/proof/public/control files; no OS read-denial jail.',
               'limits': ['One diagnostic sample, no cross-host or paper speedup claim.', 'Nested printed clocks overlap; top-level arrival windows and sampled stage CPU/RSS only.',
                          'Full-system established security 0; target120; all inherited required gaps and c309bb08b9af OPEN.']}
    (out / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(receipt['status'])

if __name__ == '__main__': main()
