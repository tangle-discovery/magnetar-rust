#!/usr/bin/env python3
"""Baseline CLI rejection and exact outer framing receipt; no theorem verdict."""
import argparse, hashlib, json, os, platform, struct, subprocess, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
STAGES = ('virtual_spartan','twist_regs','twist_ram','twist_tape','tape_scan',
          'twist_state','router_shift','router_store','shout','mosaic')
def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def framing(raw):
    if len(raw)<16 or raw[:4]!=b'MAGP': raise ValueError('bad header')
    ver,logt,retired=struct.unpack_from('<III',raw,4)
    if ver!=1 or logt>24 or retired>1<<logt: raise ValueError('bad header values')
    pos=16; sizes={'header':16,'section_length_prefixes':40}
    for stage in STAGES:
        if pos+4>len(raw): raise ValueError('truncated prefix')
        n,=struct.unpack_from('<I',raw,pos);pos+=4
        if pos+n>len(raw): raise ValueError('truncated payload')
        sizes[stage]=n;pos+=n
    if pos!=len(raw) or sum(sizes.values())!=len(raw): raise ValueError('trailing bytes')
    return dict(T=1<<logt,retired=retired,components=sizes,total_bytes=len(raw))
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--out',required=True)
    ap.add_argument('--cycles',type=int,default=4096);ap.add_argument('--selfcheck',action='store_true')
    args=ap.parse_args();out=Path(args.out).resolve();out.mkdir(parents=True,exist_ok=True)
    env=dict(os.environ,RUSTC_WRAPPER='');rows=[]
    def run(name,argv,reject=False,cwd=ROOT):
        start=time.monotonic()
        with (out/(name+'.log')).open('wb') as f:
            p=subprocess.run(list(map(str,argv)),cwd=cwd,env=env,stdout=f,stderr=subprocess.STDOUT)
        rows.append(dict(name=name,argv=list(map(str,argv)),cwd=str(cwd),exit=p.returncode,
                         wall_seconds=time.monotonic()-start,expected='nonzero' if reject else 0))
        (out/'commands.json').write_text(json.dumps(rows,indent=2)+'\n')
        if (p.returncode==0)==reject or (reject and p.returncode not in (1,2)):
            raise RuntimeError(name+' failed or crashed; inspect retained log')
    run('build',['cargo','build','--release','--offline','--locked'])
    bins={k:ROOT/'target/release'/('magnetar-'+k) for k in ('preprocess','prove','verify')}
    guest=ROOT/'guests/fibonacci.elf';guest2=ROOT/'guests/stream-copy.elf'
    seed=out/'seed.bin';seed.write_bytes(bytes(range(32)))
    vk,vk2,proof,public=[out/n for n in ('vk.bin','vk2.bin','proof.bin','public.json')]
    run('preprocess',[bins['preprocess'],'--program',guest,'--vk',vk])
    run('preprocess_cross',[bins['preprocess'],'--program',guest2,'--vk',vk2])
    if vk.stat().st_size>4096: raise RuntimeError('oversized vk')
    run('prove',[bins['prove'],'--program',guest,'--input',seed,'--cycles',args.cycles,'--proof',proof,'--public',public])
    verify=[bins['verify'],'--vk',vk,'--cycles',args.cycles,'--proof',proof,'--public',public]
    run('honest',verify,cwd=out)
    honest=json.loads(public.read_text())
    a,x,y,_=struct.unpack('<QQQQ',seed.read_bytes())
    for _ in range(16+(a&31)): x,y=y,(x+y)&((1<<64)-1)
    if honest['input']!=seed.read_bytes().hex() or honest['output']!=struct.pack('<Q',x).hex():
        raise RuntimeError('public input/output differs from workload specification')
    wrong=dict(honest);b=bytearray.fromhex(wrong['output'])
    if not b: raise RuntimeError('empty output cannot calibrate wrong-output probe')
    b[0]^=1;wrong['output']=b.hex();bad_public=out/'wrong-output.json'
    bad_public.write_text(json.dumps(wrong)+'\n')
    run('wrong_output',verify[:-1]+[bad_public],True,out)
    cross=list(verify);cross[2]=vk2;run('cross_program',cross,True,out)
    raw=proof.read_bytes();anatomy=framing(raw);calibrated=[]
    for label,bad in [('truncated',raw[:-1]),('trailing',raw+b'\0'),('bad_magic',b'X'+raw[1:])]:
        try: framing(bad)
        except ValueError: calibrated.append(label)
        else: raise RuntimeError('framing accepted degraded '+label)
    for pos in sorted({0,4,8,12,16,len(raw)//4,len(raw)//2,3*len(raw)//4,len(raw)-1}):
        b=bytearray(raw);b[pos]^=1;bad_proof=out/'tampered.bin';bad_proof.write_bytes(b)
        cmd=list(verify);cmd[6]=bad_proof;run('tamper_'+str(pos),cmd,True,out)
    names=subprocess.check_output(['git','ls-files','-z','crates','Cargo.toml','Cargo.lock','vendor','.cargo'],cwd=ROOT).split(b'\0')
    sources={p.decode():sha(ROOT/p.decode()) for p in names if p}
    (out/'source-hashes.json').write_text(json.dumps(sources,sort_keys=True,indent=2)+'\n')
    info=dict(source_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
              protocol_source_manifest_sha256=sha(out/'source-hashes.json'),binary_sha256={k:sha(v) for k,v in bins.items()},
              input_sha256=sha(seed),input_hex=seed.read_bytes().hex(),guest_sha256=sha(guest),cross_guest_sha256=sha(guest2),
              proof_sha256=sha(proof),vk_sha256=sha(vk),public_sha256=sha(public),requested_cycles=args.cycles,**anatomy,
              framing_calibration_rejects=calibrated,platform=platform.platform(),cpu_affinity=sorted(os.sched_getaffinity(0)),
              rustc=subprocess.check_output(['rustc','--version'],text=True).strip(),
              cpu_info=Path('/proc/cpuinfo').read_text(),cgroup={k:Path('/sys/fs/cgroup',k).read_text().strip() for k in ('cpu.max','cpuset.cpus.effective','memory.max')},
              full_security_theorem_status='UNKNOWN; independent opening audit and root required-claim closure required',selfcheck='not requested')
    (out/'receipt.json').write_text(json.dumps(info,indent=2)+'\n')
    if args.selfcheck:
        run('selfcheck',['bash','scripts/selfcheck.sh']);info['selfcheck']='exit 0; inspect log for SKIP entries'
        (out/'receipt.json').write_text(json.dumps(info,indent=2)+'\n')
    print('BASELINE_GATES_RECORDED',anatomy['total_bytes'],'T',anatomy['T'],'retired',anatomy['retired'])
if __name__=='__main__': main()
