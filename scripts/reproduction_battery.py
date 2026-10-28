#!/usr/bin/env python3
"""All manifest guests and retained historical adversarial probe generators."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import random
import shutil

from reproduction_ladder import SEED, parse_warm
from reproduction_native import clean_env, digest, run, save


def main(a):
    src=Path(a.source).resolve();work=Path(a.work).resolve();out=work/'public';out.mkdir(exist_ok=True)
    binary=src/'target/release';seed=work/'seed.bin';seed.write_bytes(bytes.fromhex(SEED))
    cpus=[0,1,2,3];env=clean_env();results=[]
    manifest=json.loads((src/'magnetar.json').read_text())
    for name,program in manifest['guests'].items():
        print(name+' START',flush=True)
        d=out/name;d.mkdir(exist_ok=True);elf=src/program
        capsule=d/'capsule';capsule.mkdir(exist_ok=True);shutil.copy2(binary/'magnetar-verify',capsule/'magnetar-verify')
        allow=[str(capsule),'/usr/lib','/lib','/lib64','/nix/store','/etc/ld.so.cache','/dev/null','/proc']
        def call(tag,argv,extra=None,jail=None,cwd=d,timeout=1200):
            e=dict(env);e.update(extra or {})
            return run(argv,cwd,d/tag,e,timeout,cpus,jail)
        row={'guest':name,'elf':digest(elf),'seed':digest(seed)};results.append(row)
        r=call('interpret',[binary/'rvrun',elf,SEED,'--cycles','16777216']);assert r.get('returncode')==0
        expected=r['stdout'].strip();row['interpreter_output']=expected
        # Native independent host-side workload specification, compiled separately.
        if a.expected:
            r=call('expected',[Path(a.expected).resolve(),name,SEED]);assert r.get('returncode')==0
            assert r['stdout'].strip()==expected, 'independent host spec disagreement'
            row['host_spec_output']=r['stdout'].strip()
        vk=d/'vk.bin';proof=d/'proof.bin';public=d/'public.json'
        r=call('preprocess',[binary/'magnetar-preprocess','--program',elf,'--vk',vk]);assert r.get('returncode')==0
        assert vk.stat().st_size<=4096
        r=call('prove',[binary/'magnetar-prove','--program',elf,'--input',seed,'--cycles','4096','--proof',proof,'--public',public],{'MAGNETAR_TIMING':'1'})
        if r.get('returncode')!=0:
            row.update(status='REQUIRED_CLAIM_GAP',error='honest prove failed');save(out/'results.json',results);raise RuntimeError(name+' honest prove')
        pj=json.loads(public.read_text());assert pj['output']==expected,'proved output mismatch'
        for f in (vk,proof,public):shutil.copy2(f,capsule/f.name)
        argv=[capsule/'magnetar-verify','--vk','vk.bin','--cycles','4096','--proof','proof.bin','--public','public.json']
        def verify(tag,va=argv,extra=None):return call(tag,va,extra,allow,capsule,120)
        cold=[verify('cli-'+str(i)) for i in range(4)]
        assert all(r.get('returncode')==0 and 'ACCEPT' in r.get('stderr','') for r in cold),'honest CLI failure'
        row['cli_samples']=[{key:r[key] for key in ('wall_ms','cpu_ms','returncode')} for r in cold]
        r=verify('honest',extra={'MAGNETAR_VERIFY_REPEAT':'4'});row['warm_ms']=parse_warm(r)
        row['honest']=True;row['probes']=[]
        b=proof.read_bytes();row['log2_t']=int.from_bytes(b[8:12],'little');row['retired']=int.from_bytes(b[12:16],'little')
        for pos in sorted(set(range(0,len(b),len(b)//16))|{0,4,8,12,len(b)-1}):
            mutant=bytearray(b);mutant[pos]^=1;(capsule/'flip.bin').write_bytes(mutant)
            va=list(argv);va[va.index('--proof')+1]='flip.bin';r=verify('flip-'+str(pos),va)
            ok=r.get('returncode')==1 and 'REJECT' in r['stderr'];row['probes'].append({'kind':'flip','offset':pos,'xor':1,'reject':ok})
            if not ok:save(out/'results.json',results);raise RuntimeError('REQUIRED CLAIM GAP '+name+' flip')
        ob=bytearray.fromhex(pj['output']);ob[0]^=1;pj['output']=ob.hex();(capsule/'wrong.json').write_text(json.dumps(pj))
        va=list(argv);va[va.index('--public')+1]='wrong.json';r=verify('wrong-output',va)
        row['probes'].append({'kind':'wrong_output','reject':r.get('returncode')==1 and 'REJECT' in r['stderr']})
        other='fibonacci' if name!='fibonacci' else 'hot-cell-increment'
        r=call('cross-preprocess',[binary/'magnetar-preprocess','--program',src/manifest['guests'][other],'--vk',capsule/'cross.bin']);assert r.get('returncode')==0
        va=list(argv);va[va.index('--vk')+1]='cross.bin';r=verify('cross-key',va)
        row['probes'].append({'kind':'cross_key','guest':other,'reject':r.get('returncode')==1 and 'REJECT' in r['stderr']})
        if not all(p['reject'] for p in row['probes']):save(out/'results.json',results);raise RuntimeError('REQUIRED CLAIM GAP '+name+' public/key')
        row['artifacts']={f.name:digest(f) for f in (elf,seed,vk,proof,public)}
        row.update(status='measured',proof_B=len(b),vk_B=vk.stat().st_size);save(out/'results.json',results)
        print(f'{name} ACCEPT {len(row["probes"])} sampled rejections proof{len(b)} logT{row["log2_t"]}',flush=True)
    print('PUBLIC_15_PASS',flush=True)


def depth(a):
    src=Path(a.source).resolve();work=Path(a.work).resolve();base=work/'main/e12';out=work/'depth';out.mkdir(exist_ok=True)
    spec=importlib.util.spec_from_file_location('historical_depth',src/'scripts/verdict-hunt/tamper_depth.py')
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    mod.W=str(out);mod.rng=random.Random(0xBEEF2026)
    binary=work/'main/capsule/magnetar-verify';shutil.copy2(binary,out/'magnetar-verify')
    for n in ('vk.bin','proof.bin','public.json'):shutil.copy2(base/n,out/n)
    allow=[str(out),'/usr/lib','/lib','/lib64','/nix/store','/etc/ld.so.cache','/dev/null','/proc']
    cases=[]
    def verify(tag,vk,proof,public,must,cycles=4096):
        argv=[out/'magnetar-verify','--vk',vk,'--proof',proof,'--public',public,'--cycles',str(cycles)]
        r=run(argv,out,out/('receipt-'+str(len(cases))),clean_env(),120,[0,1,2,3],allow)
        rc=r.get('returncode');verdict='ACCEPT' if rc==0 else 'REJECT' if rc==1 and 'REJECT' in r['stderr'] else 'UNEXPECTED'
        case={'case':tag,'must':must,'outcome':verdict,'cycles':cycles,'artifacts':{str(f):digest(f) for f in (vk,proof,public)}}
        cases.append(case);save(out/'coverage.json',cases)
        if verdict=='UNEXPECTED' or (must=='reject' and verdict!='REJECT') or (must=='accept' and verdict!='ACCEPT'):
            raise RuntimeError('REQUIRED CLAIM GAP '+tag)
    verify('honest',out/'vk.bin',out/'proof.bin',out/'public.json','accept')
    for case,p in mod.path_mutants('proof',(base/'proof.bin').read_bytes(),'bin'):
        verify(case,out/'vk.bin',Path(p),out/'public.json','reject')
    for case,p in mod.path_mutants('vk',(base/'vk.bin').read_bytes(),'vk'):
        verify(case,Path(p),out/'proof.bin',out/'public.json','reject')
    vkb=(base/'vk.bin').read_bytes()
    for tag,b in [('trunc154',vkb[:-1]),('trunc100',vkb[:100]),('trunc1',vkb[:1]),('plus1',vkb+b'\0')]:
        p=out/('vk-explicit-'+tag+'.vk');p.write_bytes(b)
        verify('vk:'+tag,p,out/'proof.bin',out/'public.json','reject')
    for case,p,must in mod.json_mutants((base/'public.json').read_text()):
        verify(case,out/'vk.bin',out/'proof.bin',Path(p),must)
    for n in (1,2,4096,65536,1<<21,1<<24,(1<<31)-1,(1<<32)-1):
        verify('cycles:'+str(n),out/'vk.bin',out/'proof.bin',out/'public.json','either',n)
    print('HISTORICAL_DEPTH_PASS '+str(len(cases)),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--source',required=True);p.add_argument('--work',required=True)
    p.add_argument('--expected');p.add_argument('--depth',action='store_true');a=p.parse_args()
    if a.depth:depth(a)
    else:main(a)
