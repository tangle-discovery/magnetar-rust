#!/usr/bin/env python3
"""Fetch pinned, independent audit instruments into this arm's ignored tools/.

This never changes production dependencies. Production Cargo remains offline.
Pass --second-zkvm to clone/build the exact operation probes as well.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import urllib.request
import zipfile
from capture import ARM, ART, REPO, ENV

def main():
    p=argparse.ArgumentParser(); p.add_argument('--second-zkvm',action='store_true'); a=p.parse_args()
    pins=json.loads((ART/'tool-pins.json').read_text())
    tools=ARM/'tools'; tools.mkdir(exist_ok=True)
    for item in pins['downloads']:
        path=ARM/item['local']
        if not path.exists():
            path.parent.mkdir(parents=True,exist_ok=True)
            urllib.request.urlretrieve(item['url'],path)
        assert hashlib.sha256(path.read_bytes()).hexdigest()==item['sha256'],item['url']
    subprocess.run(['dpkg-deb','-x',str(tools/'qemu-user.deb'),str(tools/'qemu')],check=True)
    with tarfile.open(tools/'geth-alltools.tar.gz') as t: t.extractall(tools,filter='data')
    with tarfile.open(tools/'sp1-cli.tar.gz') as t: t.extractall(tools,filter='data')
    subprocess.run(['gcc','-shared','-fPIC','-O2','-DLITTLE_ENDIAN',str(ART/'XKCP-Keccak-readable-and-compact.c'),
                    '-o',str(tools/'libxkcp-reference.so')],check=True)
    if a.second_zkvm:
        for name,remote,revision in [('jolt','https://github.com/a16z/jolt.git',pins['jolt_source']),
                                      ('sp1','https://github.com/succinctlabs/sp1.git',pins['sp1_source'])]:
            path=tools/name
            if not path.exists(): subprocess.run(['git','clone',remote,str(path)],check=True)
            subprocess.run(['git','-C',str(path),'checkout','--detach',revision],check=True)
        # Cargo discovery starts outside the production repo so its offline
        # vendor replacement cannot apply to these separately sourced tools.
        subprocess.run(['rustup','toolchain','install','1.95','--profile','minimal'],env=ENV,check=True,cwd=REPO.parent)
        subprocess.run(['cargo','+1.95','build','--release','--locked','--manifest-path',str(tools/'jolt/Cargo.toml'),
                        '-p','tracer','--bin','jolt-emu'],env=ENV,check=True,cwd=REPO.parent)
        subprocess.run(['cargo','+1.95','build','--release','--locked','--manifest-path',str(ARM/'sp1-operation/Cargo.toml')],
                       env=ENV,check=True,cwd=REPO.parent)
    print('REFERENCE_TOOLS_READY; operation/coverage still requires actual guest probes')

if __name__=='__main__': main()
