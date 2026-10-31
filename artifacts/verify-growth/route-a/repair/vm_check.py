#!/usr/bin/env python3
"""Fresh VM-derived VS reduction. Kernel denies program/source reads in verifier."""
import ctypes,hashlib,json,os,pathlib,resource,shutil,statistics,struct,subprocess,time
P=pathlib.Path(__file__).resolve().parent
ROOT=P.parents[3]
RUN=P/'vm'
JAIL=P/'vm-jail'
JAIL.mkdir(exist_ok=True)
ENV=dict(os.environ,MAGNETAR_THREADS='1',RAYON_NUM_THREADS='1')
REC=[]
def sha(p):return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
libc=ctypes.CDLL(None,use_errno=True);libc.syscall.restype=ctypes.c_long
ABI=libc.syscall(444,0,0,1)
def restrict():
 class Rule(ctypes.Structure):_fields_=[('handled',ctypes.c_uint64)]
 class Path(ctypes.Structure):_pack_=1;_fields_=[('access',ctypes.c_uint64),('fd',ctypes.c_int32)]
 rights=1|4|8;r=Rule(rights);fd=libc.syscall(444,ctypes.byref(r),ctypes.sizeof(r),0)
 if fd<0:raise OSError(ctypes.get_errno(),'ruleset')
 for p in [JAIL,pathlib.Path('/nix/store'),pathlib.Path('/lib'),pathlib.Path('/lib64'),pathlib.Path('/usr/lib')]:
  if p.exists():
   f=os.open(p,os.O_PATH|os.O_CLOEXEC);q=Path(rights,f)
   if libc.syscall(445,fd,1,ctypes.byref(q),0)<0:raise OSError(ctypes.get_errno(),'path rule')
   os.close(f)
 if libc.prctl(38,1,0,0,0)!=0 or libc.syscall(446,fd,0)<0:raise OSError(ctypes.get_errno(),'restrict')
 os.close(fd)
 for p in [ROOT/'guests/fibonacci.elf',ROOT/'.route-a-repair/crates/mspartan/src/lib.rs']:
  try:f=os.open(p,os.O_RDONLY)
  except PermissionError:pass
  else:os.close(f);raise RuntimeError('program/source accessible')
 os.write(2,b'LANDLOCK_PROGRAM_AND_SOURCE_DENIED\n')
def run(tag,argv,jail=False,success=True):
 before=resource.getrusage(resource.RUSAGE_CHILDREN);start=time.perf_counter_ns()
 p=subprocess.run(list(map(str,argv)),env=ENV,cwd=JAIL if jail else ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE,preexec_fn=restrict if jail else None)
 wall=(time.perf_counter_ns()-start)/1e6;after=resource.getrusage(resource.RUSAGE_CHILDREN)
 cpu=(after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime)*1000
 (P/(tag+'.stdout')).write_bytes(p.stdout);(P/(tag+'.stderr')).write_bytes(p.stderr)
 REC.append(dict(tag=tag,argv=list(map(str,argv)),cwd=str(JAIL if jail else ROOT),env={'MAGNETAR_THREADS':'1','RAYON_NUM_THREADS':'1'},returncode=p.returncode,cold_ms=wall,cpu_ms=cpu,landlock=jail))
 (P/'vm-commands.json').write_text(json.dumps(REC,indent=2)+'\n')
 assert (p.returncode==0)==success,REC[-1]
 return p
run('vm-prove',[P/'independent-bin','vm-prove',ROOT/'guests/fibonacci.elf',RUN])
# Independent public Fibonacci output oracle.
a,b,c,d=struct.unpack('<4Q',(RUN/'input.bin').read_bytes());x,y=b,c
for i in range(16+(a&31)):x,y=y,(x+y)&((1<<64)-1)
assert (RUN/'output.bin').read_bytes()==struct.pack('<Q',x)
shutil.copy2(P/'independent-bin',JAIL/'audit-bin')
for case in ['honest','wrong-output','wrong-input','cross-program']:
 dest=JAIL/case;shutil.copytree(RUN,dest,dirs_exist_ok=True)
p=JAIL/'wrong-output/output.bin';b=bytearray(p.read_bytes());b[0]^=1;p.write_bytes(b)
p=JAIL/'wrong-input/input.bin';b=bytearray(p.read_bytes());b[0]^=1;p.write_bytes(b)
p=JAIL/'cross-program/vk.bin';b=bytearray(p.read_bytes());b[11:43]=hashlib.sha256((ROOT/'guests/hot-cell-increment.elf').read_bytes()).digest();p.write_bytes(b)
for i in range(3):run('vm-honest-'+str(i),[JAIL/'audit-bin','vm-verify','honest','honest.bin'],True)
run('vm-adaptive',[JAIL/'audit-bin','vm-verify','honest','adaptive.bin'],True,False)
for case in ['wrong-output','wrong-input','cross-program']:run('vm-'+case,[JAIL/'audit-bin','vm-verify',case,'honest.bin'],True,False)
p=JAIL/'honest/honest.bin';b=p.read_bytes()
# Distinct parser/coefficient/terminal positions. Every altered proof is hashed.
mutations=[]
for i,idx in enumerate(sorted(set([0,4,16,len(b)//3,len(b)//2,len(b)-33,len(b)-1]))):
 q=bytearray(b);q[idx]^=1;name=f'flip-{i}.bin';(p.parent/name).write_bytes(q)
 run('vm-'+name,[JAIL/'audit-bin','vm-verify','honest',name],True,False)
 mutations.append(dict(index=idx,sha256=hashlib.sha256(q).hexdigest()))
w=run('vm-warm',[JAIL/'audit-bin','vm-verify','honest','honest.bin','warm'],True)
warm=[float(l.split()[-1])for l in w.stdout.decode().splitlines()if l.startswith('VM_REDUCTION_WARM')]
lt,retired=struct.unpack('<II',(RUN/'header.bin').read_bytes())
summary=dict(kind='evidence',source='3f5e98cde2fa3ebee842fc743e9dcc1bb3e0218d',prefix_source='d311d445a48eaeff29d26520b190848a7e134edd',protocol3_source='d311d445a48eaeff29d26520b190848a7e134edd',T=1<<lt,retired=retired,proof_bytes=len(b),input_sha256=sha(RUN/'input.bin'),cold_ms=statistics.median(r['cold_ms']for r in REC if r['tag'].startswith('vm-honest-')),cpu_ms=statistics.median(r['cpu_ms']for r in REC if r['tag'].startswith('vm-honest-')),warm_ms=statistics.median(warm),warm_samples_ms=warm,rejects=4+len(mutations),mutations=mutations,landlock_abi=ABI,hashes={f.name:dict(sha256=sha(f),bytes=f.stat().st_size)for f in RUN.iterdir()if f.is_file()},program_sha256=sha(ROOT/'guests/fibonacci.elf'),other_program_sha256=sha(ROOT/'guests/hot-cell-increment.elf'),binary_sha256=sha(P/'independent-bin'),scope='VS stage ONLY, using exact extracted NEW complete prefix and fixed supplied precommitment cm_G/ROM/RAM roots. Roots are not opened at this boundary. No full C3 CLI acceptance, PCS, continuity-helper, or security theorem verdict. Cross-program probe substitutes exact other ELF hash in VK; no other-program preprocessing claimed.',timing='cold includes native process startup, Landlock, key/proof IO and relation reconstruction; CPU child user+system. warm includes only repeated virtual_spartan_verify after parsing/relation/prefix, excludes C3/PCS and public relation reconstruction. Cache state/load uncontrolled.')
(P/'vm-summary.json').write_text(json.dumps(summary,indent=2)+'\n')
(P/'table.txt').write_text('source | input_sha256 | T | retired | proof_bytes | cold_ms | cpu_ms | warm_ms | rejects\n'+f"{summary['source']} | {summary['input_sha256']} | {summary['T']} | {retired} | {len(b)} (VS-only) | {summary['cold_ms']:.6f} | {summary['cpu_ms']:.6f} | {summary['warm_ms']:.6f} | {summary['rejects']}/{summary['rejects']} VS-boundary\n")
print('FRESH_VM_VS_HONEST_ACCEPT_ADAPTIVE_AND_ORDINARY_REJECT',summary['rejects'])
