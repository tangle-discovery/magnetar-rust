#!/usr/bin/env python3
"""Independent real-CLI canary for noncanonical Twist fresh-option tags."""
import argparse, hashlib, json, struct, subprocess, tempfile
from pathlib import Path

def locate(raw):
    if len(raw)<16 or raw[:4]!=b'MAGP': raise ValueError('bad proof header')
    ver,lt,retired=struct.unpack_from('<III',raw,4)
    if ver!=1 or lt>24 or retired>(1<<lt): raise ValueError('bad proof dimensions')
    sections=[];pos=16
    for _ in range(10):
        if pos+4>len(raw): raise ValueError('missing section prefix')
        n,=struct.unpack_from('<I',raw,pos);pos+=4
        if pos+n>len(raw): raise ValueError('truncated section')
        sections.append((pos,n));pos+=n
    if pos!=len(raw): raise ValueError('trailing proof bytes')
    start,length=sections[1];end=start+length;pos=start
    def take(n):
        nonlocal pos
        if n<0 or pos+n>end: raise ValueError('truncated register section')
        old=pos;pos+=n;return old
    def count(): return struct.unpack_from('<I',raw,take(4))[0]
    def fields(n): take(32*n)
    def sc():
        n=count()
        if n>(end-pos)//4: raise ValueError('invalid round count')
        for _ in range(n): fields(count())
        n=count();take(36*n)
        fields(count())
    fields(6);fields(count());fields(count())
    n=count()
    if n>(end-pos)//12: raise ValueError('invalid i2 count')
    for _ in range(n): sc()
    sc();n=count()
    if n>(end-pos)//12: raise ValueError('invalid i1 count')
    for _ in range(n): sc()
    fields(count());n=count()
    if n>(end-pos)//4: raise ValueError('invalid increment group count')
    for _ in range(n): fields(count())
    tagpos=take(4);tag,=struct.unpack_from('<I',raw,tagpos)
    return tagpos,tag,dict(T=1<<lt,retired=retired,total_bytes=len(raw),sections=sections)

def main():
    ap=argparse.ArgumentParser()
    for arg in ('proof','vk','public','verifier','report'):ap.add_argument('--'+arg,required=True)
    ap.add_argument('--cycles',type=int,default=4096);args=ap.parse_args()
    proof=Path(args.proof).resolve();raw=proof.read_bytes();pos,tag,dims=locate(raw)
    if tag!=0:raise ValueError('canary requires a register fresh=None fixture')
    verifier=Path(args.verifier).resolve();vk=Path(args.vk).resolve();public=Path(args.public).resolve()
    def check(p):
        cp=subprocess.run([str(verifier),'--vk',str(vk),'--cycles',str(args.cycles),'--proof',str(p),'--public',str(public)],capture_output=True)
        return dict(exit=cp.returncode,stderr=cp.stderr.decode(errors='replace')[:500])
    rows={'honest':check(proof)}
    with tempfile.TemporaryDirectory(prefix='tag-canary-',dir=Path(args.report).resolve().parent) as td:
        for value in (2,3,255):
            b=bytearray(raw);struct.pack_into('<I',b,pos,value)
            changed=[i for i,(x,y) in enumerate(zip(raw,b)) if x!=y]
            if changed!=[pos]:raise RuntimeError('mutation is not exactly one byte')
            p=Path(td)/f'tag-{value}.bin';p.write_bytes(b);rows[str(value)]=check(p)
    passed=rows['honest']['exit']==0 and all(rows[str(v)]['exit'] in (1,2) for v in (2,3,255))
    result=dict(status='PASS' if passed else 'FAIL',**dims,tag_offset=pos,original_tag=tag,requested_cycles=args.cycles,
                proof_sha256=hashlib.sha256(raw).hexdigest(),verifier_sha256=hashlib.sha256(verifier.read_bytes()).hexdigest(),
                vk_sha256=hashlib.sha256(vk.read_bytes()).hexdigest(),public_sha256=hashlib.sha256(public.read_bytes()).hexdigest(),rows=rows)
    Path(args.report).write_text(json.dumps(result,indent=2)+'\n')
    print('TWIST_FRESH_TAG_CANARY',result['status'],'offset',pos,'T',dims['T'],'retired',dims['retired'])
    raise SystemExit(0 if passed else 1)
if __name__=='__main__':main()
