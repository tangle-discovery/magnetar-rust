#!/usr/bin/env python3
"""Rerunnable ordered frozen releases; no integration, release or shared code edits."""
import argparse
import glob
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from reproduction_ladder import SOURCES
from reproduction_native import clean_env, digest, run, save


def main(a):
    repo=Path(a.repo).resolve();work=Path(a.work).resolve();work.mkdir(parents=True,exist_ok=True)
    scripts=Path(__file__).resolve().parent
    cargo=shutil.which('cargo') or next(iter(glob.glob('/nix/store/*cargo-1.99.1-*/bin/cargo')),None)
    rust=shutil.which('rustc') or next(iter(glob.glob('/nix/store/*rust-default-1.99.1/bin/rustc')),None)
    if not cargo or not rust:raise RuntimeError('existing Rust/Cargo not found; no installation attempted')
    versions={'cargo':digest(cargo),'rustc':digest(rust),
              'cargo_V':subprocess.check_output([cargo,'-V'],text=True),
              'rustc_vV':subprocess.check_output([rust,'-vV'],text=True)}
    save(work/'compiler-identities.json',versions)
    for label in a.labels:
        src=(Path(a.source_parent) if a.source_parent else work)/('frozen-'+label)
        if not src.exists():subprocess.run(['git','-C',str(repo),'worktree','add','--detach',str(src),SOURCES[label]],check=True)
        assert subprocess.check_output(['git','-C',str(src),'rev-parse','HEAD'],text=True).strip()==SOURCES[label]
        assert not subprocess.check_output(['git','-C',str(src),'diff','--name-only'],text=True).strip()
        manifest=json.loads((src/'magnetar.json').read_text())
        audited={p.name:{'identity':digest(p),'text':p.read_text()} for p in (src/'scripts').iterdir() if p.name.startswith(('routea','verify','selfcheck'))}
        save(work/(label+'-script-audit.json'),audited)
        for p in audited:subprocess.run(['bash','-n',str(src/'scripts'/p)],check=True)
        # A unique empty writable Cargo home on every build invocation.
        cargo_home=tempfile.mkdtemp(prefix='cargo-'+label+'-',dir=work)
        env=clean_env({'CARGO_HOME':cargo_home,'RUSTC':rust,
                       'PATH':str(Path(cargo).parent)+':'+str(Path(rust).parent)+':/usr/bin:/bin'})
        build=run(manifest['build'],src,work/'receipts'/(label+'-build'),env,900,[0,1,2,3])
        if build.get('returncode')!=0:raise RuntimeError(label+' offline build blocked; see native receipt')
        deps=src/'target/release/deps';trace=work/(label+'-trace')
        argv=[rust,'--edition=2021','-C','opt-level=3','-C','panic=abort','-L','dependency='+str(deps),
              '--extern','mvm='+glob.glob(str(deps/'libmvm-*.rlib'))[0],
              '--extern','mprove='+glob.glob(str(deps/'libmprove-*.rlib'))[0],str(scripts/'reproduction_trace.rs'),'-o',str(trace)]
        r=run(argv,repo,work/'receipts'/(label+'-trace-build'),env,120,[0,1,2,3]);assert r.get('returncode')==0
        for cmd in ([sys.executable,str(scripts/'reproduction_ladder.py'),'--source-dir',str(src),'--work',str(work),'--label',label],
                    [sys.executable,str(scripts/'reproduction_collect.py'),'--source',str(src),'--work',str(work),'--label',label,'--trace',str(trace)]):
            subprocess.run(cmd,check=True)
        print('FROZEN_SOURCE_COMPLETE '+label,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--repo',required=True);p.add_argument('--work',required=True)
    p.add_argument('--source-parent');p.add_argument('--labels',nargs='+',choices=SOURCES,default=list(SOURCES));a=p.parse_args();main(a)
