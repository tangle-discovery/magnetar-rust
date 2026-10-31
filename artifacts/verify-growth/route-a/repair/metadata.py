#!/usr/bin/env python3
import pathlib,json,hashlib,subprocess,os,datetime,resource
P=pathlib.Path(__file__).resolve().parent;R=P.parents[3];W=R.parent
REF='3f5e98cde2fa3ebee842fc743e9dcc1bb3e0218d'
def run(args):
 p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);return {'argv':args,'rc':p.returncode,'stdout':p.stdout,'stderr':p.stderr}
def digest(b):return hashlib.sha256(b).hexdigest()
def blob(ref,p):return subprocess.check_output(['git','-C',str(R),'show',ref+':'+p])
meta={'kind':'evidence','utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'allocated_sandbox':'sandbox-633ab6e876fa (runtime-declared identity)','container_hostname':os.uname().nodename,'uname':list(os.uname()),'workspace':str(W),'experiment_cwd':str(R/'.route-a-repair'),'source':REF,'source_tree':subprocess.check_output(['git','-C',str(R),'rev-parse',REF+'^{tree}'],text=True).strip(),'worker_ref':'refs/disco/magnetar-rust-sandbox-20261031f/sandbox-4140509dd6f8','worker_ref_observed':'1cede80b1d12072c5f44443d56b77ba58eebaaa1','audit_branch':subprocess.check_output(['git','-C',str(R),'branch','--show-current'],text=True).strip(),'preserved_audit':'2e01f881fe084094fe687e8330781f9da402abb9','cpu_affinity':sorted(os.sched_getaffinity(0)),'cpu':run(['lscpu','--json']),'compiler':run(['rustc','-Vv']),'cargo':run(['cargo','-V']),'rlimits':{str(n):resource.getrlimit(getattr(resource,n))for n in ['RLIMIT_AS','RLIMIT_CPU','RLIMIT_NOFILE','RLIMIT_NPROC','RLIMIT_STACK']},'profile':'Production rlibs Cargo release opt-level=3,thin LTO,codegen-units=4,panic=abort. Audit binary rustc --edition=2021 -O -C panic=abort; literal argv in build_independent.sh. No custom target-cpu or RUSTFLAGS.','env':{k:os.environ.get(k)for k in ['MAGNETAR_THREADS','RAYON_NUM_THREADS','CARGO_BUILD_JOBS','RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS','RUSTC_WRAPPER','CARGO_HOME']},'costs':'token totals/dollars/subscription billing source UNKNOWN. One allocated container observed; physical boxes/fleet/grandchildren UNKNOWN; no descendants spawned.'}
profile=W/'inputs/profile-examples/codex.json'
meta['declared_profile']=json.loads(profile.read_text())['model'] if profile.exists() else 'UNKNOWN: canonical profile not mounted in standalone replay; original receipt in published metadata.'
# Whitelisted process arguments only. Never record full command lines or environment.
observed=[]
for p in pathlib.Path('/proc').glob('[0-9]*/cmdline'):
 try:a=p.read_bytes().decode().split('\0')
 except (OSError,UnicodeError):continue
 if not a or pathlib.Path(a[0]).name!='codex':continue
 d={}
 if '--model'in a:d['model']=a[a.index('--model')+1]
 for x in a:
  if x.startswith('model_reasoning_effort='):d['reasoningEffort']=x.split('=',1)[1]
 if d:observed.append(d)
meta['observed_codex_launch_flags']=observed
meta['served_model_verification']='Launch argv may show gpt-6.1-sol/xhigh; backend served model and subscription receipt/billing unverified.'
meta['cgroup']={}
for n in ['cpu.max','cpu.stat','memory.max','memory.events','cpuset.cpus.effective','cpuset.mems.effective']:
 p=pathlib.Path('/sys/fs/cgroup')/n
 if p.exists():meta['cgroup'][n]=p.read_text()
meta['sources']={}
files=subprocess.check_output(['git','-C',str(R),'ls-tree','-r','--name-only',REF,'crates','Cargo.toml','Cargo.lock','.cargo/config.toml'],text=True).splitlines()
for p in files:meta['sources'][p]={'sha256':digest(blob(REF,p))}
meta['canonical_mounts']={}
for folder in ['inputs','skills']:
 for p in sorted((W/folder).rglob('*')):
  if p.is_file():meta['canonical_mounts'][str(p.relative_to(W))]={'bytes':p.stat().st_size,'sha256':digest(p.read_bytes())}
meta['artifacts']={}
for p in sorted(P.rglob('*')):
 if p.is_file() and p.name!='metadata.json' and 'vm-jail' not in p.parts and '.knowledge' not in p.parts:
  meta['artifacts'][str(p.relative_to(P))]={'bytes':p.stat().st_size,'sha256':digest(p.read_bytes())}
(P/'metadata.json').write_text(json.dumps(meta,indent=2)+'\n')
print('METADATA_REBOUND',meta['container_hostname'],meta['source'],observed)
