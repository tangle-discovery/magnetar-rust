#!/usr/bin/env python3
"""Subprotocol-only real-trace fresh/frozen gate. Full C3 verdict is UNKNOWN."""
import hashlib,json,os,pathlib,resource,shutil,subprocess,sys,time,struct
HERE=pathlib.Path(__file__).resolve().parent;BASE=HERE.parent;ROOT=HERE.parents[3]
sys.path.insert(0,str(BASE));from landlock import restrict
OUT=HERE/'vs-stage';OUT.mkdir(exist_ok=True)
BINARY=HERE/'vs_stage'
ENV=os.environ.copy();ENV.update(MAGNETAR_THREADS='2',RAYON_NUM_THREADS='2',MAGNETAR_COMMIT_THREADS='2')
sha=lambda p:hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def run(label,args,jailed=False):
 argv=[str(BINARY),*map(str,args)];cwd=OUT if jailed else ROOT
 def pre():
  resource.setrlimit(resource.RLIMIT_CORE,(0,0))
  if jailed:restrict(OUT,BINARY,BASE/'baseline/program.elf')
 start=time.perf_counter_ns()
 with (OUT/(label+'.stdout')).open('wb') as out,(OUT/(label+'.stderr')).open('wb') as err:
  p=subprocess.Popen(argv,cwd=cwd,env=ENV,stdout=out,stderr=err,preexec_fn=pre)
  _,status,r=os.wait4(p.pid,0);p.returncode=os.waitstatus_to_exitcode(status)
 row={'argv':argv,'cwd':str(cwd),'exit':p.returncode,'cold_ms':(time.perf_counter_ns()-start)/1e6,'cpu_ms':1000*(r.ru_utime+r.ru_stime),'peak_rss_kib':r.ru_maxrss,'landlock':jailed,'stdout_sha256':sha(OUT/(label+'.stdout')),'stderr_sha256':sha(OUT/(label+'.stderr'))}
 if jailed:assert 'PROGRAM_READ_DENIED' in (OUT/(label+'.stderr')).read_text()
 print(label,p.returncode,flush=True);return row
rows={}
for name in ['vk.bin','public.json']:shutil.copy2(BASE/'baseline'/name,OUT/name)
shutil.copy2(BASE/'baseline/mutated.bin',OUT/'frozen-mutant.bin')
rows['prove']=run('prove',['prove',BASE/'baseline/program.elf',BASE/'baseline/vk.bin',BASE/'baseline/public.json',OUT/'fresh-vs.bin'])
assert rows['prove']['exit']==0
rows['honest']=run('honest',['verify','vk.bin','public.json','fresh-vs.bin'],True);assert rows['honest']['exit']==0
rows['frozen']=run('frozen',['verify-frozen','vk.bin','public.json','frozen-mutant.bin'],True);assert rows['frozen']['exit']==2
rows['mutate']=run('mutate',['mutate','vk.bin','public.json','fresh-vs.bin','adaptive-mutant.bin'],True);assert rows['mutate']['exit']==0
rows['adaptive']=run('adaptive',['verify','vk.bin','public.json','adaptive-mutant.bin'],True);assert rows['adaptive']['exit']==2
bad_public=json.loads((OUT/'public.json').read_text());bad_public['input']=('01' if bad_public['input'][:2]!='01' else '00')+bad_public['input'][2:]
(OUT/'wrong-input.json').write_text(json.dumps(bad_public))
rows['wrong-input']=run('wrong-input',['verify','vk.bin','wrong-input.json','fresh-vs.bin'],True);assert rows['wrong-input']['exit']==2
bad=bytearray((OUT/'fresh-vs.bin').read_bytes());bad[12]^=1;(OUT/'byte-tamper.bin').write_bytes(bad)
rows['byte-tamper']=run('byte-tamper',['verify','vk.bin','public.json','byte-tamper.bin'],True);assert rows['byte-tamper']['exit']==2
_,_,log_t,retired=struct.unpack('<4sIII',(BASE/'baseline/proof.bin').read_bytes()[:16])
assert (1<<log_t)==4096
row={'repaired_source' :'3f5e98cde2fa3ebee842fc743e9dcc1bb3e0218d','fixture_application_source':'029e43bcc983da04005b29b2bae1dbf0cdec6ed7','scope':'real-trace virtual-Spartan subprotocol; no full C3/PCS/memory verdict','T':1<<log_t,'retired':retired,'retired_provenance':'frozen source-bound C3 header and independent native rvrun control on identical program/input; fresh VS q asserted at proof generation','source_hashes':{p:sha(ROOT/p) for p in ['crates/mspartan/src/lib.rs','crates/mspartan/src/r1cs.rs','crates/mspartan/src/simd.rs','crates/mspartan/src/virtual.rs','crates/msumcheck/src/lib.rs','crates/msumcheck/src/compact.rs']},'binary_sha256':sha(BINARY),'shared_library_sha256':{p:sha(ROOT/'target/growth-cost-baseline/target/release'/p) for p in ['libmfield.rlib','libmhash.rlib','libmprove.rlib']},'harness_sha256':{p:sha(HERE/p) for p in ['vs_stage.rs','build_vs_stage.sh','run_vs_stage.py']},'fixture_hashes':{p:sha(BASE/'baseline'/p) for p in ['seed.bin','program.elf','vk.bin','public.json','proof.bin','mutated.bin']},'artifacts_sha256':{p.name:sha(p) for p in OUT.iterdir() if p.is_file()},'rows':rows,'full_C3_verdict':'UNKNOWN','independent_Route_A_verdict':'UNKNOWN'}
(OUT/'summary.json').write_text(json.dumps(row,indent=2)+'\n')
print('source | input_sha256 | T | retired | proof_bytes | cold_ms | cpu_ms | warm_ms | rejects')
print(' | '.join(map(str,[row['repaired_source'],sha(BASE/'baseline/seed.bin'),row['T'],row['retired'],(OUT/'fresh-vs.bin').stat().st_size,rows['honest']['cold_ms'],rows['honest']['cpu_ms'],'UNKNOWN','frozen/adaptive/wrong-input/byte-tamper reject; VS scope only'])))
print('REAL_TRACE_VS_FRESH_HONEST_ACCEPT_FROZEN_AND_ADAPTIVE_REJECT_PROGRAM_DENIED')
