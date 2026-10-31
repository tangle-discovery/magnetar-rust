#!/usr/bin/env python3
"""Build and rerun opening audit against the shared current repository crates."""
import hashlib, json, os, pathlib, platform, re, subprocess, sys
ROOT = pathlib.Path(__file__).resolve().parents[3]
BASE = ROOT / 'scripts/proof-size/opening'
ART = BASE / 'artifacts'
LOG = BASE / 'logs'
ART.mkdir(exist_ok=True); LOG.mkdir(exist_ok=True)
os.chdir(ROOT)
os.environ.pop('RUSTC_WRAPPER', None)
os.environ['PATH'] = '/opt/cache/cargo/bin:' + os.environ['PATH']
os.environ.update(MAGNETAR_THREADS='4', RAYON_NUM_THREADS='4')
def run(argv, name, expect=0):
    p = subprocess.run(list(map(str,argv)), capture_output=True, text=True)
    (LOG / (name+'.log')).write_text(p.stdout+p.stderr)
    if expect is not None and p.returncode != expect:
        raise RuntimeError((name,p.returncode,p.stdout[-500:],p.stderr[-1000:]))
    return p
def digest(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
run(['cargo','build','--release','--offline','--locked'], 'build')
deps = ROOT/'target/release/deps'
argv=['rustc','--edition=2021','-O','-C','panic=abort',BASE/'audit.rs','-L','dependency='+str(deps),'-o',ART/'audit']
for n in ['mprove','mpcs','mhash','mfield','mpoly']:
    libs=list(deps.glob('lib'+n+'-*.rlib'))
    assert len(libs)==1,(n,libs)
    argv += ['--extern',n+'='+str(libs[0])]
run(argv,'harness-build')
for n in [34,35,36]:
    p=run([ART/'audit','--corner',n],'corner-'+str(n),expect=None)
    assert p.returncode == (0 if n==34 else -6), (n,p.returncode)
seed=bytes(range(32));(ART/'seed.bin').write_bytes(seed)
bins=ROOT/'target/release'
run([bins/'magnetar-preprocess','--program','guests/fibonacci.elf','--vk',ART/'vk.bin'],'preprocess')
run([bins/'magnetar-preprocess','--program','guests/hot-cell-increment.elf','--vk',ART/'other-vk.bin'],'other-preprocess')
run([bins/'magnetar-prove','--program','guests/fibonacci.elf','--input',ART/'seed.bin','--cycles','4096','--proof',ART/'proof.bin','--public',ART/'public.json'],'honest-prove')
def verify(proof='proof.bin',public='public.json',vk='vk.bin',name='honest-verify',expect=0):
    return run([bins/'magnetar-verify','--vk',ART/vk,'--cycles','4096','--proof',ART/proof,'--public',ART/public],name,expect)
verify()
public=json.loads((ART/'public.json').read_text())
bad=dict(public);bad['output']=bytes([int(public['output'][:2],16)^1]).hex()+public['output'][2:]
(ART/'wrong-public.json').write_text(json.dumps(bad))
assert verify(public='wrong-public.json',name='wrong-output',expect=None).returncode != 0
assert verify(vk='other-vk.bin',name='cross-program',expect=None).returncode != 0
proof=(ART/'proof.bin').read_bytes()
sections=[];off=16
names=['vs','regs','ram','tape','scan','state','shift','store','shout','mosaic']
for name in names:
    n=int.from_bytes(proof[off:off+4],'little');off+=4;sections.append((name,off,n));off+=n
assert off==len(proof)
for name,start,n in sections:
    b=bytearray(proof);b[start+n//2]^=1;(ART/'tamper.bin').write_bytes(b)
    assert verify(proof='tamper.bin',name='tamper-'+name,expect=None).returncode != 0
for name,b in [('truncated',proof[:-1]),('trailing',proof+b'\x00')]:
    (ART/'tamper.bin').write_bytes(b)
    assert verify(proof='tamper.bin',name=name,expect=None).returncode != 0
p=run([ART/'audit',ART/'proof.bin',ART/'vk.bin',len(bytes.fromhex(public['output'])),ART],'harness')
assert 'AUDIT_HARNESS PASS' in p.stdout
tag=(ART/'regs.noncanonical-tag.bin').read_bytes()
b=bytearray(proof);_,start,n=sections[1];assert len(tag)==n;b[start:start+n]=tag;(ART/'noncanonical.bin').write_bytes(b)
accepted=verify(proof='noncanonical.bin',name='noncanonical-tag',expect=None).returncode==0
assert accepted, 'The source canonicality finding changed: re-audit it.'
hashes={str(x.relative_to(ROOT)):digest(x) for x in [BASE/'audit.rs',BASE/'run.py',ART/'audit',ART/'seed.bin',ART/'proof.bin',ART/'vk.bin',ART/'public.json',ROOT/'guests/fibonacci.elf',ROOT/'guests/hot-cell-increment.elf']+[bins/n for n in ['magnetar-prove','magnetar-preprocess','magnetar-verify']]}
source_files=['crates/mpcs/src/params.rs','crates/mpcs/src/evalarg.rs','crates/mpcs/src/commit.rs','crates/mpcs/src/rs.rs','crates/mhash/src/transcript.rs','crates/mhash/src/merkle.rs','crates/mprove/src/c3.rs','crates/mprove/src/pcs.rs','crates/mprove/src/memwire.rs','crates/mmem/src/dep/field.rs','docs/SOUNDNESS.md']
hashes.update({p:digest(ROOT/p) for p in source_files})
engine_base='9a945f651e3b2f2e1b1e78901c497ea10b9872e5'
assert not subprocess.check_output(['git','diff',engine_base,'--','crates','Cargo.toml','Cargo.lock','.cargo','docs/SOUNDNESS.md'])
report={'source_commit':engine_base,
        'source_tree':subprocess.check_output(['git','rev-parse',engine_base+'^{tree}'],text=True).strip(),
        'audit_commit':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
        'T':1<<int.from_bytes(proof[8:12],'little'),'retired':int.from_bytes(proof[12:16],'little'),
        'proof_bytes':len(proof),'sections':sections,'hashes':hashes,
        'hardware':run(['lscpu'],'hardware').stdout,'cpu_max':pathlib.Path('/sys/fs/cgroup/cpu.max').read_text(),
        'memory_max':pathlib.Path('/sys/fs/cgroup/memory.max').read_text(),
        'rustc':subprocess.check_output(['rustc','--version'],text=True).strip(),
        'harness_output':p.stdout,'noncanonical_tag_accepted':accepted,
        'checks':'honest; wrong-output; cross-program; ten section byte tampers; truncated; trailing; targeted PCS codec; prototype dictionary malformed cases',
        'full_security_bits':'UNKNOWN: late commitment, mixed-field ledger and ROM/QROM conversion gaps'}
(ART/'report.json').write_text(json.dumps(report,indent=2)+'\n')
print(p.stdout,end='');print('OPENING_AUDIT_REPRODUCED')
