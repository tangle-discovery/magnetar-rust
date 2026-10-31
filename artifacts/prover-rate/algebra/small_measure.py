#!/usr/bin/env python3
"""Bounded honest CLI proof on the incumbent. No product modifications."""
import hashlib,json,os,pathlib,resource,subprocess,time
root=pathlib.Path(__file__).resolve().parents[3]
os.chdir(root)
out=pathlib.Path('artifacts/prover-rate/algebra/scratch');out.mkdir(exist_ok=True)
prefix=pathlib.Path('artifacts/prover-rate/algebra')
guest='guests/scale/bin/fibonacci-scale.e12.elf'
(out/'seed.bin').write_bytes(bytes(32))
env=dict(os.environ,MAGNETAR_THREADS='8',RAYON_NUM_THREADS='8',MAGNETAR_TIMING='1',MAGNETAR_RSS='1',MAGNETAR_VSR='1',MAGNETAR_ROUND_TIMING='1')
def run(args,log):
    before=resource.getrusage(resource.RUSAGE_CHILDREN)
    t0=time.monotonic(); max_threads=0
    with open(prefix/log,'w') as f:
        p=subprocess.Popen(args,stdout=f,stderr=subprocess.STDOUT,env=env)
        while p.poll() is None:
            try:max_threads=max(max_threads,len(list(pathlib.Path(f'/proc/{p.pid}/task').iterdir())))
            except FileNotFoundError:pass
            time.sleep(.01)
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    return {'argv':args,'exit':p.returncode,'elapsed_s':time.monotonic()-t0,'cpu_s':after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,'rss_kib':after.ru_maxrss,'threads_sampled_max':max_threads,'rss_scope':'RUSAGE_CHILDREN high-water; may include previous child'}
pp=run(['target/release/magnetar-preprocess','--program',guest,'--vk',str(out/'vk.bin')],'small-preprocess.log');assert pp['exit']==0
pr=run(['target/release/magnetar-prove','--program',guest,'--input',str(out/'seed.bin'),'--cycles','4096','--proof',str(out/'proof.bin'),'--public',str(out/'public.json')],'small-prove.log');assert pr['exit']==0
vf=run(['target/release/magnetar-verify','--vk',str(out/'vk.bin'),'--cycles','4096','--proof',str(out/'proof.bin'),'--public',str(out/'public.json')],'small-verify.log');assert vf['exit']==0
record={'source':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),'product_source':'9a945f651e3b2f2e1b1e78901c497ea10b9872e5','guest_sha256':hashlib.sha256(pathlib.Path(guest).read_bytes()).hexdigest(),'input_hex':bytes(32).hex(),'prove_binary_sha256':hashlib.sha256(pathlib.Path('target/release/magnetar-prove').read_bytes()).hexdigest(),'preprocess':pp,'prove':pr,'verify':vf,'thread_env':{k:env[k] for k in ['MAGNETAR_THREADS','RAYON_NUM_THREADS']}}
(prefix/'small-measure.json').write_text(json.dumps(record,indent=2)+'\n')
print(json.dumps(record,indent=2))
