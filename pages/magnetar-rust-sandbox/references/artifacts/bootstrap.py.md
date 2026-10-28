```python
#!/usr/bin/env python3
"""Build pinned external references entirely in the workspace, without sudo."""
import argparse,hashlib,json,os,pathlib,shutil,subprocess,time,urllib.request
ROOT=pathlib.Path(__file__).resolve().parents[2]
BASE=ROOT/'references/rv64';UP=BASE/'upstream'
PINS={'qemu':('https://github.com/qemu/qemu.git','ccaea6b2656ec6eab966585f7b16438208f98de7'),'jolt-current':('https://github.com/a16z/jolt.git','8800b6ed9aff48f365efa15729f53261d6514f82')}
def run(argv,cwd=ROOT,env=None):
    start=time.monotonic();r=subprocess.run(list(map(str,argv)),cwd=cwd,env=env)
    with (BASE/'evidence/bootstrap-commands.jsonl').open('a') as f:f.write(json.dumps({'argv':list(map(str,argv)),'cwd':str(cwd),'returncode':r.returncode,'wall_seconds':time.monotonic()-start})+'\n')
    r.check_returncode()
def apply(repo,patch):
    if subprocess.run(['git','apply','--reverse','--check',str(patch)],cwd=repo,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode:run(['git','apply',patch],repo)
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--jobs',type=int,default=4);ap.add_argument('--akita',action='store_true');a=ap.parse_args();UP.mkdir(exist_ok=True)
    sources=json.loads((BASE/'evidence/sources.json').read_text());debs=UP/'debs';debs.mkdir(exist_ok=True);sysroot=UP/'sysroot';sysroot.mkdir(exist_ok=True)
    for rec in sources['debian_packages']:
        p=debs/rec['file']
        if not p.exists():urllib.request.urlretrieve(rec['url'],p)
        assert hashlib.sha256(p.read_bytes()).hexdigest()==rec['sha256'],p
        run(['dpkg-deb','-x',p,sysroot])
    for name,(url,commit) in PINS.items():
        repo=UP/name
        if not (repo/'.git').exists():
            repo.mkdir(exist_ok=True);run(['git','init'],repo);run(['git','remote','add','origin',url],repo);run(['git','fetch','--depth','1','origin',commit],repo);run(['git','checkout','--detach',commit],repo)
        assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=repo,text=True).strip()==commit
    apply(UP/'qemu',BASE/'qemu-loader.patch');apply(UP/'jolt-current',BASE/'jolt-memory-base.patch')
    env=os.environ.copy();env.pop('RUSTC_WRAPPER',None);env.pop('RUSTC_WORKSPACE_WRAPPER',None)
    env.update(CARGO_HOME='/home/agent/.cargo',RUSTUP_HOME='/home/agent/.rustup',PIP_CACHE_DIR='/home/agent/.cache/pip')
    rustbin=pathlib.Path('/home/agent/.cargo/bin');assert (rustbin/'rustc').exists(),'Install Rust 1.99.1 in /home/agent/.cargo and .rustup first'
    version=subprocess.check_output([rustbin/'rustc','--version'],env=env,text=True);assert version.startswith('rustc 1.99.1 '),version
    env['PATH']=str(sysroot/'usr/bin')+':'+str(rustbin)+':'+env['PATH']
    qenv=env.copy();qenv.update(PKG_CONFIG_PATH=str(sysroot/'usr/lib/x86_64-linux-gnu/pkgconfig'),PKG_CONFIG_SYSROOT_DIR=str(sysroot))
    build=UP/'qemu/build';build.mkdir(exist_ok=True)
    run(['../configure','--target-list=riscv64-linux-user','--disable-docs','--disable-tools','--disable-system','--disable-guest-agent','--disable-plugins','--disable-werror'],build,qenv)
    run(['make',f'-j{a.jobs}'],build,qenv)
    run([rustbin/'cargo','build','--release','--offline','--locked','-p','mvm'],ROOT,env)
    run([rustbin/'rustc','--edition','2021','-O','-C','panic=abort',BASE/'magnetar_exec.rs','--extern','mvm=target/release/libmvm.rlib','-L','dependency=target/release/deps','-o','target/release/magnetar-exec'],ROOT,env)
    examples=UP/'jolt-current/crates/jolt-prover/examples';examples.mkdir(exist_ok=True)
    for src,dst in [('jolt_host.rs','magnetar_reference.rs'),('jolt_verify.rs','magnetar_verify.rs')]:shutil.copy2(BASE/src,examples/dst)
    jenv=env.copy();jenv.update(RUSTUP_TOOLCHAIN='stable',CARGO_BUILD_JOBS=str(a.jobs),CARGO_PROFILE_RELEASE_LTO='off',CARGO_PROFILE_RELEASE_DEBUG='0',CARGO_PROFILE_RELEASE_CODEGEN_UNITS='16')
    # Cargo searches cwd ancestors for config; run outside the Magnetar vendor config.
    for example in ['magnetar_reference','magnetar_verify']:
        run([rustbin/'cargo','build','--manifest-path',UP/'jolt-current/Cargo.toml','--release','--locked','-p','jolt-prover','--example',example],ROOT.parent,jenv)
    work=BASE/'work';work.mkdir(exist_ok=True);benv=env.copy();benv['LD_LIBRARY_PATH']=str(sysroot/'usr/lib/x86_64-linux-gnu');bindir=sysroot/'usr/bin'
    # A static bridge build is retained only as an inspectable template. Actual
    # per-guest bridge placement/assembly argv are emitted by jolt_envelope.py.
    run([bindir/'riscv64-linux-gnu-as','-march=rv64i_zicsr','-o',work/'jolt_bridge.o',BASE/'jolt_bridge.S'],ROOT,benv)
    run([bindir/'riscv64-linux-gnu-ld','-T',BASE/'bridge.ld','-o',work/'jolt_bridge.elf',work/'jolt_bridge.o'],ROOT,benv)
    run([bindir/'riscv64-linux-gnu-objcopy','-O','binary','--only-section=.text',work/'jolt_bridge.elf',work/'jolt_bridge.bin'],ROOT,benv)
    for name,flags in [('abi-probe',['--defsym','MAGNETAR_PROBE_LOW_RAM=1']),('abi-probe-io',[])]:
        run([bindir/'riscv64-linux-gnu-as','-march=rv64i',*flags,'-o',work/(name+'.o'),BASE/'abi_probe.S'],ROOT,benv)
        run([bindir/'riscv64-linux-gnu-ld','-T',BASE/'probe.ld','-o',work/(name+'.elf'),work/(name+'.o')],ROOT,benv)
    run(['python3',BASE/'jolt_envelope.py'],ROOT,env)
    from jolt_envelope import envelope
    record=envelope(work/'abi-probe-io.elf',work/'envelopes/abi-probe-io.elf')
    (BASE/'evidence/jolt-abi-envelope.json').write_text(json.dumps(record,indent=2)+'\n')
    if a.akita:
        for src,dst in [('jolt_akita_host.rs','magnetar_akita_reference.rs'),('jolt_akita_verify.rs','magnetar_akita_verify.rs')]:shutil.copy2(BASE/src,examples/dst)
        for example in ['magnetar_akita_reference','magnetar_akita_verify']:
            run([rustbin/'cargo','build','--manifest-path',UP/'jolt-current/Cargo.toml','--release','--locked','-p','jolt-prover','--features','akita','--example',example],ROOT.parent,jenv)
    print('REFERENCE_BOOTSTRAP_OK')
if __name__=='__main__':main()
```
