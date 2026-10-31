#!/usr/bin/env python3
"""Rerun the primitive checks, real codec measurement and conditional arithmetic."""
import glob
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
env = dict(os.environ)
# The sandbox ships split Nix toolchain components outside PATH. A normal
# Rust installation needs no special handling. No packages are installed.
if not shutil.which('cargo') or not shutil.which('rustc'):
    cargo = sorted(glob.glob('/nix/store/*-cargo-1.99.1-*/bin/cargo'))
    rustc = sorted(glob.glob('/nix/store/*-rustc-1.99.1-*/bin/rustc'))
    std = sorted(glob.glob('/nix/store/*-rust-std-1.99.1-x86_64-unknown-linux-gnu'))
    if not cargo or not rustc or not std:
        raise SystemExit('Rust cargo/rustc/std unavailable; install a local toolchain first')
    env['PATH'] = ':'.join([str(Path(cargo[0]).parent), str(Path(rustc[0]).parent), env['PATH']])
    env['RUSTFLAGS'] = f'--sysroot {std[0]}'
    env['RUSTDOCFLAGS'] = f'--sysroot {std[0]}'
env['RUSTC_WRAPPER'] = ''


def run(argv, output, errors=None):
    with (HERE/output).open('w') as out:
        if errors:
            with (HERE/errors).open('w') as err:
                subprocess.run(argv, cwd=ROOT, env=env, stdout=out, stderr=err, check=True)
        else:
            subprocess.run(argv, cwd=ROOT, env=env, stdout=out, stderr=subprocess.STDOUT, check=True)


run(['cargo','test','-p','mhash','--offline','--locked'], 'mhash-test.log')
run(['cargo','run','-p','mpcs','--example','security_size','--release','--offline','--locked'],
    'codec-size.csv', 'codec-size-build.log')
run(['cargo','run','-p','mhash','--example','security_hash_cost','--release','--offline','--locked'],
    'hash-cost.csv', 'hash-cost-build.log')
for script, output in [('source_audit.py','source-audit.json'),
                       ('finite_loss.py','loss-results.json'),
                       ('migration_cost.py','migration-cost.json')]:
    run([sys.executable,str(HERE/script)], output)
print('NONINTERACTIVE_CHECKS_PASS: primitive/codec checks; GAP_REMAINS')
