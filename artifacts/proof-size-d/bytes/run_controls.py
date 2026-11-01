#!/usr/bin/env python3
"""Freeze native source/binary/workload and run byte-accounting controls."""
import argparse, hashlib, json, os, platform, resource, subprocess, time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
OUT=Path(__file__).resolve().parent
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def run(argv, dest, expected=0):
    t=time.monotonic();u0=resource.getrusage(resource.RUSAGE_CHILDREN)
    r=subprocess.run([str(x) for x in argv],cwd=dest,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    u=resource.getrusage(resource.RUSAGE_CHILDREN)
    name='command-'+str(len(commands));(dest/(name+'.log')).write_bytes(r.stdout)
    d=dict(argv=[str(x) for x in argv],cwd=str(dest),exit=r.returncode,wall_seconds=time.monotonic()-t,
           child_cpu_seconds=u.ru_utime+u.ru_stime-u0.ru_utime-u0.ru_stime,child_lifetime_peak_rss_KiB=u.ru_maxrss,log=name+'.log')
    commands.append(d)
    if (r.returncode!=0 if expected==0 else r.returncode<=0):raise RuntimeError(d)
    return r.stdout.decode()
def write_json(p,d):p.write_text(json.dumps(d,indent=2)+'\n')
if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--occupied',action='store_true');args=ap.parse_args()
    commands=[]
    seed=bytes.fromhex('cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2') if args.occupied else bytes(range(32))
    seed_path=OUT/('occupied-seed32.bin' if args.occupied else 'seed32.bin');seed_path.write_bytes(seed)
    binaries={p.name:digest(p) for p in (ROOT/'target/release').glob('magnetar-*') if p.is_file() and p.suffix!='.d'}
    sources={str(p.relative_to(ROOT)):digest(p) for base in ['crates','guests','vendor','.cargo'] for p in (ROOT/base).rglob('*') if p.is_file()}
    for f in ['Cargo.toml','Cargo.lock','magnetar.json','gaps.json']:sources[f]=digest(ROOT/f)
    hardware={'platform':platform.platform(),'uname':list(platform.uname()),'cpuinfo':Path('/proc/cpuinfo').read_text(),'cgroup':Path('/proc/self/cgroup').read_text(),'affinity':sorted(os.sched_getaffinity(0))}
    for f in ['cpu.max','cpuset.cpus.effective','memory.max','memory.peak','memory.current']:
        p=Path('/sys/fs/cgroup')/f;hardware[f]=p.read_text().strip() if p.exists() else 'UNKNOWN'
    manifest=dict(source_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),source_tree=sources,binaries=binaries,
                  compiler=subprocess.check_output(['rustc','-Vv'],text=True),cargo=subprocess.check_output(['cargo','-V'],text=True),
                  rustc_sha256=digest(Path(subprocess.check_output(['rustc','--print','sysroot'],text=True).strip())/'bin/rustc'),
                  profile='release opt-level3 lto=thin codegen-units=4 panic=abort (Cargo.toml)',seed32_hex=seed.hex(),seed32_sha256=digest(seed_path),
                  native_identity=json.loads((OUT/'native-identity.json').read_text()),hardware=hardware)
    write_json(OUT/('occupied-frozen-manifest.json' if args.occupied else 'frozen-manifest.json'),manifest)
    for budget in [4096,16384]:
        dest=OUT/f'{"occupied" if args.occupied else "current"}-{budget}';dest.mkdir(exist_ok=False)
        bin=ROOT/'target/release';elf=ROOT/(f'guests/scale/bin/fibonacci-scale.e{budget.bit_length()-1}.elf' if args.occupied else 'guests/fibonacci.elf')
        trace=json.loads(run([OUT/'native_receipt',elf,seed_path,str(budget)],dest))
        run([bin/'magnetar-preprocess','--program',elf,'--vk',dest/'vk.bin'],dest)
        run([bin/'magnetar-prove','--program',elf,'--input',seed_path,'--cycles',str(budget),'--proof',dest/'proof.bin','--public',dest/'public.json'],dest)
        verify=[bin/'magnetar-verify','--vk',dest/'vk.bin','--cycles',str(budget),'--proof',dest/'proof.bin','--public',dest/'public.json']
        run(verify,dest)
        good=(dest/'proof.bin').read_bytes();bad=bytearray(good);bad[len(bad)//2]^=1;(dest/'flipped.bin').write_bytes(bad)
        cmd=verify.copy();cmd[6]=dest/'flipped.bin';run(cmd,dest,1)
        pub=json.loads((dest/'public.json').read_text());out=bytearray.fromhex(pub['output']);out[0]^=1;pub['output']=out.hex();write_json(dest/'wrong-output.json',pub)
        cmd=verify.copy();cmd[8]=dest/'wrong-output.json';run(cmd,dest,1)
        cmd=verify.copy();cmd[4]=str(budget+1);run(cmd,dest,1)
        run([bin/'magnetar-preprocess','--program',ROOT/'guests/hot-cell-increment.elf','--vk',dest/'cross-vk.bin'],dest)
        cmd=verify.copy();cmd[2]=dest/'cross-vk.bin';run(cmd,dest,1)
        run(['python3',OUT/'account.py','--proof',dest/'proof.bin','--vk',dest/'vk.bin','--params',OUT/'params.jsonl','--mosaic-log-bits',str(trace['mosaic_log_bits']),'--out',dest/'anatomy.json'],dest)
        d=dict(trace=trace,commands=commands,elf_sha256=digest(elf),elf=str(elf.relative_to(ROOT)),seed32_hex=seed.hex(),proof_sha256=digest(dest/'proof.bin'),vk_sha256=digest(dest/'vk.bin'),
               gates='honest accepts; flipped proof, wrong output, wrong request and cross-program key reject',scope='program-free working directory; not OS read-denial jail; no full-system soundness claim')
        write_json(dest/'receipt.json',d);commands=[]
        print('NATIVE_BYTES_CONTROL_PASS',budget,len(good),flush=True)
