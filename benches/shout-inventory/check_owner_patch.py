#!/usr/bin/env python3
"""Type-check proposed owner hunks in a disposable detached checkout.

This instrument never edits the delivery branch's c3/memwire files and never
builds or executes a native CLI for the proposed activation. Production
activation, protocol/key selection and direct-only layout stay owner-owned.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def command(argv, cwd, log):
    run = subprocess.run([str(x) for x in argv], cwd=cwd, capture_output=True)
    with log.open('ab') as stream:
        stream.write(('$ ' + json.dumps([str(x) for x in argv]) + '\n').encode())
        stream.write(run.stdout); stream.write(run.stderr)
    if run.returncode:
        raise RuntimeError((argv, run.returncode, run.stderr.decode(errors='replace')[-3000:]))
    return run.stdout


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--source', default='HEAD')
    ap.add_argument('--patch', type=Path, default=Path('benches/shout-inventory/owner-seam.patch'))
    args = ap.parse_args()
    root = Path(subprocess.check_output(['git','rev-parse','--show-toplevel'],text=True).strip())
    source = subprocess.check_output(['git','rev-parse',args.source],cwd=root,text=True).strip()
    patch = (root/args.patch).resolve(); patch_hash = sha(patch.read_bytes())
    out = root/'target/shout-owner-review'; out.mkdir(parents=True,exist_ok=True)
    log = out/('check-'+source[:12]+'-'+patch_hash[:12]+'.log')
    receipt = log.with_suffix('.json')
    assert not log.exists(), 'Use the retained receipt or choose a new source/patch; no silent rerun'
    files = ['crates/mprove/src/c3.rs','crates/mprove/src/memwire256.rs']
    primary = {name:sha((root/name).read_bytes()) for name in files}
    overlay = out/(source[:12]+'-'+patch_hash[:12])
    command(['git','worktree','add','--detach',overlay,source],root,log)
    command(['git','apply','--check',patch],overlay,log)
    command(['git','apply',patch],overlay,log)
    cargo = shutil.which('cargo')
    if cargo is None:
        cargo = next((str(p) for p in [Path('/opt/cache/cargo/bin/cargo'),Path.home()/'.cargo/bin/cargo'] if p.is_file()),None)
    assert cargo, 'Rust toolchain unavailable'
    env = os.environ.copy()
    env['PATH'] = str(Path(cargo).parent)+os.pathsep+env.get('PATH','')
    env['RUSTC_WRAPPER'] = ''
    env['RUSTC'] = str(Path(cargo).parent/'rustc')
    argv = [cargo,'check','-p','mprove','--lib','--tests','--offline','--locked',
            '--target-dir',str(root/'target/shout-owner-typecheck')]
    run = subprocess.run(argv,cwd=overlay,env=env,capture_output=True)
    with log.open('ab') as stream:
        stream.write(('$ '+json.dumps(argv)+'\n').encode()); stream.write(run.stdout); stream.write(run.stderr)
    unchanged = {name:sha((root/name).read_bytes()) for name in files}
    assert unchanged == primary, 'Primary owner files changed'
    data = dict(status='SHOUT_OWNER_PATCH_TYPECHECK_PASS' if run.returncode == 0 else 'SHOUT_OWNER_PATCH_TYPECHECK_FAIL',
        source=source, patch_sha256=patch_hash, argv=argv, exit=run.returncode,
        overlay=str(overlay), primary_owner_sha256=primary, primary_unchanged=True,
        log_sha256=sha(log.read_bytes()),
        overlay_diff_sha256=sha(subprocess.check_output(['git','diff'],cwd=overlay)),
        native_activation=False, native_cli_executed=False)
    receipt.write_text(json.dumps(data,indent=2)+'\n')
    print(data['status'], 'source='+source, 'exit='+str(run.returncode), 'primary_unchanged=True', 'receipt='+str(receipt.relative_to(root)))
    if run.returncode:
        print(run.stderr.decode(errors='replace')[-5000:])
    raise SystemExit(run.returncode)


if __name__ == '__main__':
    main()
