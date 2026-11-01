#!/usr/bin/env python3
"""Run one immutable root release on another host without rebuilding it.

The caller checks out manifest.source_commit in --source-root. Preparation
verifies the release archive, every compiled source hash and selected workload.
--prepare-only performs no proof, for admission or independent packet checks.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--archive', type=Path, required=True)
    ap.add_argument('--manifest', type=Path, required=True)
    ap.add_argument('--source-root', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--prepare-only', action='store_true')
    args = ap.parse_args()
    manifest = json.loads(args.manifest.read_text())
    source, out = args.source_root.resolve(), args.out.resolve()
    git = lambda *argv: subprocess.check_output(['git', *argv], cwd=source).decode().strip()
    assert git('rev-parse', 'HEAD') == manifest['source_commit'], 'check out the exact source commit first'
    assert git('rev-parse', 'HEAD:crates') == manifest['crates_tree']
    assert not git('diff', 'HEAD', '--', 'crates', 'vendor', '.cargo', 'Cargo.toml', 'Cargo.lock')
    assert args.archive.stat().st_size == manifest['archive_bytes']
    assert sha(args.archive) == manifest['archive_sha256'], 'release archive differs'
    out.mkdir(parents=True, exist_ok=False)
    bundle = out / 'bundle'
    bundle.mkdir()
    with tarfile.open(args.archive, 'r:xz') as archive:
        archive.extractall(bundle, filter='data')
    embedded = json.loads((bundle / 'manifest.json').read_text())
    for key, value in embedded.items():
        assert manifest.get(key) == value, 'release tuple differs: ' + key
    freeze = json.loads((bundle / 'freeze.json').read_text())
    assert freeze['source_commit'] == manifest['source_commit']
    assert freeze['crates_tree'] == manifest['crates_tree']
    assert freeze['frozen_binaries'] == manifest['frozen_binaries']
    for name, expected in freeze['source_files'].items():
        path = (source / name).resolve()
        assert path.is_relative_to(source)
        assert sha(path) == expected, 'source/workload differs: ' + name
    bins = bundle / 'frozen-bin'
    for name, expected in manifest['frozen_binaries'].items():
        assert sha(bins / name) == expected, 'executable differs: ' + name
    assert sha(bins / 'trace-receipt') == freeze['probe']['binary_sha256']
    assert sha(source / manifest['program']) == manifest['elf_sha256']
    seed = bytes.fromhex(manifest['input_hex'])
    assert len(seed) == 32
    (out / 'input.bin').write_bytes(seed)
    command = [sys.executable, source / 'benches/prover-profile/quick_release.py',
        '--program', source / manifest['program'], '--input', out / 'input.bin',
        '--out', out / 'run', '--bin-dir', bins, '--probe', bins / 'trace-receipt',
        '--freeze', bundle / 'freeze.json', '--cycles', manifest['cycles'],
        '--protocol', manifest['protocol'], '--tape-mode', manifest['tape_mode']]
    receipt = dict(status='FROZEN_RELEASE_PREPARED', source=manifest['source_commit'],
        archive_sha256=manifest['archive_sha256'], executable_hashes=manifest['frozen_binaries'],
        source_files_verified=len(freeze['source_files']), command=list(map(str, command)),
        proof_launched=False)
    (out / 'admission.json').write_text(json.dumps(receipt, indent=2) + '\n')
    if args.prepare_only:
        print('FROZEN_RELEASE_PREPARED_ONLY; no proof launched')
        return
    subprocess.run(receipt['command'], cwd=source, check=True)
    receipt.update(status='FROZEN_RELEASE_PROFILE_COMPLETE', proof_launched=True)
    (out / 'admission.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print('FROZEN_RELEASE_PROFILE_COMPLETE')


if __name__ == '__main__':
    main()
