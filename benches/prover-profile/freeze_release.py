#!/usr/bin/env python3
"""Freeze a gated native release with a source-matched trace/relation probe."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--gates', type=Path, required=True)
    ap.add_argument('--probe-freeze', type=Path)
    ap.add_argument('--probe', type=Path)
    ap.add_argument('--build-probe', action='store_true',
                    help='compile the native trace/relation probe from this exact gated source')
    ap.add_argument('--program', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    root = Path(__file__).resolve().parents[2]
    git = lambda *a: subprocess.check_output(['git', *a], cwd=root)
    sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
    gates = json.loads(args.gates.read_text())
    assert gates['development_controls_pass'] is True
    scopes = ['crates', 'vendor', '.cargo', 'Cargo.toml', 'Cargo.lock']
    assert not git('diff', gates['source_commit'], 'HEAD', '--', *scopes)
    assert not git('diff', 'HEAD', '--', *scopes)
    if args.build_probe:
        if args.probe is not None or args.probe_freeze is not None:
            ap.error('--build-probe cannot reuse an old probe receipt')
        probe = None
    else:
        if args.probe is None or args.probe_freeze is None:
            ap.error('use --build-probe or both --probe and --probe-freeze')
        probe = json.loads(args.probe_freeze.read_text())
        # This executable also calls relation/layout/PCS builders. Matching
        # only mvm silently reuses stale R1CS work counts after an s1 repair.
        if git('diff', probe['source_commit'], 'HEAD', '--', *scopes):
            raise ValueError('probe dependencies changed; use --build-probe')
        if sha(args.probe) != probe['probe']['binary_sha256']:
            raise ValueError('probe binary differs from its source receipt')
    selected = str(args.program.resolve().relative_to(root))
    files = git('ls-files', '-z', '--', *scopes, selected).decode().split('\0')
    assert selected in files
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    bins = out / 'frozen-bin'
    bins.mkdir()
    hashes = {}
    for name in ['magnetar-prove', 'magnetar-verify', 'magnetar-preprocess']:
        p = root / 'target/release' / name
        hashes[name] = sha(p)
        assert hashes[name] == gates['hashes']['target/release/' + name]
        shutil.copyfile(p, bins / name)
        (bins / name).chmod(0o555)
    if args.build_probe:
        source = root / 'artifacts/root-j/release-profile/trace_receipt.rs'
        target = Path(os.environ.get('CARGO_TARGET_DIR', root / 'target')).resolve()
        argv = ['rustc', '--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort',
                '-L', 'dependency=' + str(target / 'release/deps')]
        for name in ['mprove', 'mvm', 'mpcs']:
            argv += ['--extern', name + '=' + str(target / ('release/lib' + name + '.rlib'))]
        argv += [str(source), '-o', str(bins / 'trace-receipt')]
        subprocess.run(argv, cwd=root, check=True)
        probe_binding = {'source': str(source.relative_to(root)), 'source_sha256': sha(source),
                         'binary_sha256': sha(bins / 'trace-receipt'), 'build_command': argv,
                         'compiled_from': git('rev-parse', 'HEAD').decode().strip()}
    else:
        shutil.copyfile(args.probe, bins / 'trace-receipt')
        probe_binding = dict(probe['probe'],
                             production_source_unchanged_from=probe['source_commit'])
    (bins / 'trace-receipt').chmod(0o555)
    receipt = dict(source_commit=git('rev-parse', 'HEAD').decode().strip(),
        crates_tree=git('rev-parse', 'HEAD:crates').decode().strip(),
        source_files={p: sha(root / p) for p in files if p},
        frozen_binaries=hashes, rustc=gates['rustc'],
        probe=probe_binding,
        gates_sha256=sha(args.gates), gates_source=gates['source_commit'])
    (out / 'freeze.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print('GATED_RELEASE_FROZEN', receipt['source_commit'], hashes)


if __name__ == '__main__':
    main()
