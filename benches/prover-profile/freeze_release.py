#!/usr/bin/env python3
"""Freeze a gated native release and reuse a source-matched trace-only probe."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--gates', type=Path, required=True)
    ap.add_argument('--probe-freeze', type=Path, required=True)
    ap.add_argument('--probe', type=Path, required=True)
    ap.add_argument('--program', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    root = Path(__file__).resolve().parents[2]
    git = lambda *a: subprocess.check_output(['git', *a], cwd=root)
    sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
    gates = json.loads(args.gates.read_text())
    probe = json.loads(args.probe_freeze.read_text())
    assert gates['development_controls_pass'] is True
    scopes = ['crates', 'vendor', '.cargo', 'Cargo.toml', 'Cargo.lock']
    assert not git('diff', gates['source_commit'], 'HEAD', '--', *scopes)
    assert not git('diff', 'HEAD', '--', *scopes)
    assert not git('diff', probe['source_commit'], 'HEAD', '--', 'crates/mvm')
    assert sha(args.probe) == probe['probe']['binary_sha256']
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
    shutil.copyfile(args.probe, bins / 'trace-receipt')
    (bins / 'trace-receipt').chmod(0o555)
    receipt = dict(source_commit=git('rev-parse', 'HEAD').decode().strip(),
        crates_tree=git('rev-parse', 'HEAD:crates').decode().strip(),
        source_files={p: sha(root / p) for p in files if p},
        frozen_binaries=hashes, rustc=gates['rustc'],
        probe=dict(probe['probe'], mvm_source_unchanged_from=probe['source_commit']),
        gates_sha256=sha(args.gates), gates_source=gates['source_commit'])
    (out / 'freeze.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print('GATED_RELEASE_FROZEN', receipt['source_commit'], hashes)


if __name__ == '__main__':
    main()
