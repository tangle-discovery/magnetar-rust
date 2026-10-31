#!/usr/bin/env python3
"""Additional real CLI boundary and instance-binding probes on a saved proof."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct


def main():
    p=argparse.ArgumentParser();p.add_argument("--repo",type=Path,required=True);p.add_argument("--case",type=Path,required=True);p.add_argument("--out",type=Path,required=True);a=p.parse_args()
    sp=importlib.util.spec_from_file_location("audit",Path(__file__).with_name("prover-witness-audit.py"));m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m)
    au=m.Audit(a.repo,a.out,120);d=a.case.resolve();o=au.out;b=(d/"proof.bin").read_bytes();pub=json.loads((d/"public.json").read_text())
    def vf(name,proof=None,public=None,vk=None,cycles="4096"):
        return au.run(name,[au.bin/"magnetar-verify","--vk",vk or d/"vk.bin","--cycles",cycles,"--proof",proof or d/"proof.bin","--public",public or d/"public.json"],reject=True)
    vf("verify-zero-cycles",cycles="0");vf("verify-nonnumeric-cycles",cycles="abc")
    au.run("verify-missing-flags",[au.bin/"magnetar-verify"],reject=True)
    au.run("preprocess-missing-flags",[au.bin/"magnetar-preprocess"],reject=True)
    for size in [1,len(b)//2,len(b)-1]:
        f=o/f"truncated-{size}.bin";f.write_bytes(b[:size]);vf(f"truncated-{size}",proof=f)
    f=o/"trailing.bin";f.write_bytes(b+b"\x00");vf("trailing-proof-byte",proof=f)
    for name,offset in [("log2-t",8),("retired",12)]:
        changed=bytearray(b);value=struct.unpack_from("<I",changed,offset)[0];struct.pack_into("<I",changed,offset,value+1);f=o/(name+".bin");f.write_bytes(changed);vf("header-"+name,proof=f)
    for field in ["program","input"]:
        changed=dict(pub);h=bytearray.fromhex(changed[field]);h[0]^=1;changed[field]=h.hex();f=o/(field+".json");m.save(f,changed);vf("public-"+field,public=f)
    long=o/"long-seed.bin";long.write_bytes(bytes(33))
    for name,seed,cycles in [("zero-cycles",d/"seed.bin","0"),("long-input",long,"4096"),("nonnumeric-cycles",d/"seed.bin","abc")]:
        au.run("prove-"+name,[au.bin/"magnetar-prove","--program",au.repo/"guests/fibonacci.elf","--input",seed,"--cycles",cycles,"--proof",o/"unexpected-proof.bin","--public",o/"unexpected-public.json"],reject=True)
    au.run("prove-missing-flags",[au.bin/"magnetar-prove"],reject=True)
    au.finish();print(f"BOUNDARY_PROBES {len(au.commands)} failures={len(au.failures)}")
    return int(bool(au.failures))


if __name__=="__main__":
    raise SystemExit(main())
