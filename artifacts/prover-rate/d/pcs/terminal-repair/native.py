#!/usr/bin/env python3
"""Freeze native observations. assess-native.py independently derives verdicts."""
import argparse,ctypes,hashlib,json,os,pathlib,re,shutil,subprocess,time
root=None
base=pathlib.Path(__file__).resolve().parent
ap=argparse.ArgumentParser();ap.add_argument('--out',required=True);ap.add_argument('--seed',required=True);ap.add_argument('--root',required=True);ap.add_argument('--target');args=ap.parse_args();root=pathlib.Path(args.root).resolve();target=pathlib.Path(args.target or os.environ.get('CARGO_TARGET_DIR',root/'target')).resolve()
out=(root/args.out).resolve();out.mkdir(parents=True,exist_ok=False)
jail=out/'verifier';jail.mkdir();prod=out/'producer';prod.mkdir()
seed=bytes.fromhex(args.seed);assert len(seed)==32
(prod/'seed.bin').write_bytes(seed)
for name in ['magnetar-preprocess','magnetar-prove']:
    shutil.copy2(target/'release'/name,prod/name)
shutil.copy2(target/'release/magnetar-verify',jail/'magnetar-verify')
libc=ctypes.CDLL(None,use_errno=True)
abi=libc.syscall(444,None,0,1)
if abi<1: raise OSError(ctypes.get_errno(),'Landlock unavailable')
READ=4;EXEC=1;DIR=8;handled=READ|EXEC|DIR
runtime_files=[]
class Ruleset(ctypes.Structure):_fields_=[('handled_access_fs',ctypes.c_uint64)]
class PathRule(ctypes.Structure):_fields_=[('allowed_access',ctypes.c_uint64),('parent_fd',ctypes.c_int)]
def restricted():
    rs=Ruleset(handled);fd=libc.syscall(444,ctypes.byref(rs),ctypes.sizeof(rs),0)
    if fd<0:raise OSError(ctypes.get_errno(),'landlock_create_ruleset')
    for path in [jail,pathlib.Path('/lib'),pathlib.Path('/lib64'),pathlib.Path('/usr/lib'),pathlib.Path('/etc/ld.so.cache'),pathlib.Path('/dev/null'),*runtime_files]:
        if not path.exists():continue
        pfd=os.open(path,os.O_PATH|os.O_CLOEXEC)
        access=handled if path.is_dir() else READ|EXEC
        rule=PathRule(access,pfd)
        if libc.syscall(445,fd,1,ctypes.byref(rule),0)<0:raise OSError(ctypes.get_errno(),'landlock_add_rule '+str(path))
        os.close(pfd)
    if libc.prctl(38,1,0,0,0)!=0:raise OSError(ctypes.get_errno(),'no_new_privs')
    if libc.syscall(446,fd,0)<0:raise OSError(ctypes.get_errno(),'landlock_restrict_self')
    os.close(fd)
observations=[]
def run(label,argv,isolated=False):
    t=time.monotonic()
    p=subprocess.run(argv,cwd=jail if isolated else root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,preexec_fn=restricted if isolated else None)
    (out/(label+'.stdout')).write_bytes(p.stdout);(out/(label+'.stderr')).write_bytes(p.stderr)
    observations.append(dict(label=label,argv=list(map(str,argv)),cwd=str(jail if isolated else root),landlock=isolated,exit=p.returncode,wall_s=time.monotonic()-t))
    (out/'observations.json').write_text(json.dumps(dict(landlock_abi=abi,source=subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip(),dirty_source=subprocess.check_output(['git','status','--porcelain'],cwd=root,text=True).splitlines(),seed=seed.hex(),commands=observations),indent=2)+'\n')
    return p.returncode
program=root/'guests/committed/fibonacci.elf';other=root/'guests/committed/hot-cell-increment.elf'
assert run('canary-build',['rustc','--edition=2021','-C','opt-level=3',str(base/'read-canary.rs'),'-o',str(jail/'read-canary')])==0
# Permit only the exact native loader/shared objects, including Nix paths.
# Program, producer binary and C3 source remain outside the allowed rules.
for executable in [jail/'read-canary',jail/'magnetar-verify']:
    dependencies=subprocess.check_output(['ldd',str(executable)],text=True)
    for path in re.findall(r'/[^\s()]+',dependencies):
        item=pathlib.Path(path)
        if item.is_file() and item not in runtime_files:runtime_files.append(item)
(out/'runtime-allowlist.json').write_text(json.dumps([str(x) for x in runtime_files],indent=2)+'\n')
assert run('read-denial',[str(jail/'read-canary'),str(program),str(prod/'magnetar-prove'),str(root/'crates/mprove/src/c3.rs')],True)==0
assert run('preprocess',[str(prod/'magnetar-preprocess'),'--program',str(program),'--vk',str(jail/'vk.bin')])==0
assert run('preprocess-other',[str(prod/'magnetar-preprocess'),'--program',str(other),'--vk',str(jail/'other-vk.bin')])==0
assert run('prove',[str(prod/'magnetar-prove'),'--program',str(program),'--input',str(prod/'seed.bin'),'--cycles','4096','--proof',str(jail/'proof.bin'),'--public',str(jail/'public.json')])==0
public=json.loads((jail/'public.json').read_text());bad=dict(public);v=bytearray.fromhex(bad['output']);v[0]^=1;bad['output']=v.hex();(jail/'wrong-output.json').write_text(json.dumps(bad)+'\n')
proof=(jail/'proof.bin').read_bytes();flipped=bytearray(proof);flipped[len(proof)//2]^=1;(jail/'byteflip.bin').write_bytes(flipped)
verifier=[str(jail/'magnetar-verify'),'--vk','vk.bin','--cycles','4096','--proof','proof.bin','--public','public.json']
run('honest',verifier,True)
cmd=verifier.copy();cmd[6]='byteflip.bin';run('byteflip',cmd,True)
cmd=verifier.copy();cmd[8]='wrong-output.json';run('wrong-output',cmd,True)
cmd=verifier.copy();cmd[2]='other-vk.bin';run('cross-program',cmd,True)
# Canonical Vk offsets: magic4 + version4 + security2 + flags1 + program32 = cm_ROM@43;
# cm_RAM0 follows cm_ROM32 + logrows4 + cols4 => @83.
vk=(jail/'vk.bin').read_bytes()
for label,index in [('stale-rom-root',43),('stale-ram0-root',83)]:
    b=bytearray(vk);b[index]^=1;(jail/(label+'.bin')).write_bytes(b)
    cmd=verifier.copy();cmd[2]=label+'.bin';run(label,cmd,True)
# Explicit final bottom-oracle and scalar edits exercise the repaired terminal,
# in addition to the generic midpoint corruption. The final section ends in
# [fixed-length bottom F256 vector][w] in both arms.
for label,index in [('bottom-oracle',len(proof)-33),('final-w',len(proof)-1)]:
    changed=bytearray(proof);changed[index]^=1;(jail/(label+'.bin')).write_bytes(changed)
    cmd=verifier.copy();cmd[6]=label+'.bin';run(label,cmd,True)
cmd=verifier.copy();cmd[4]='4095';run('wrong-request',cmd,True)
if proof.count(b'MTPCSv02')==1:
    start=proof.index(b'MTPCSv02')+40
    statement=next(line for line in (out/'prove.stderr').read_text().splitlines() if line.startswith('PCS_REDUCED oracle=0 '))
    dims=next(token[5:] for token in statement.split() if token.startswith('dims='))
    nu=int(dims.split(',')[0].split(':')[1])
    for label,index in [('joint-source-row',start),('joint-source-path',start+16*(1<<nu))]:
        changed=bytearray(proof);changed[index]^=1;(jail/(label+'.bin')).write_bytes(changed)
        cmd=verifier.copy();cmd[6]=label+'.bin';run(label,cmd,True)
hashes={str(p.relative_to(out)):dict(sha256=hashlib.sha256(p.read_bytes()).hexdigest(),bytes=p.stat().st_size) for p in out.rglob('*') if p.is_file()}
for p in [program,other,root/'Cargo.lock',root/'crates/mprove/src/c3.rs']:
    hashes[str(p.relative_to(root))]=dict(sha256=hashlib.sha256(p.read_bytes()).hexdigest(),bytes=p.stat().st_size)
(out/'hashes.json').write_text(json.dumps(hashes,indent=2)+'\n')
print(json.dumps(dict(observations=str(out/'observations.json'),commands=len(observations),scope='Native control for the supplied source; kernel-enforced program/binary read denial. Full theorem remains open.')))
