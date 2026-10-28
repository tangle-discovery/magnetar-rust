```python
#!/usr/bin/env python3
import hashlib,json,os,pathlib,platform,subprocess
ROOT=pathlib.Path(__file__).resolve().parents[2]
def digest(data):return hashlib.sha256(data).hexdigest()
def main():
    base=ROOT/'references/rv64/upstream';entries=[]
    for deb in sorted((base/'debs').glob('*.deb')):
        fields={}
        for field in ['Package','Version']:fields[field]=subprocess.check_output(['dpkg-deb','-f',str(deb),field],text=True).strip()
        info=subprocess.check_output(['apt-cache','-o','Dir::State::lists='+str(base/'apt-lists'),'show',fields['Package']+'='+fields['Version']],text=True)
        fields.update(dict(line.split(': ',1) for line in info.splitlines() if ': ' in line and not line.startswith(' ')))
        sha=digest(deb.read_bytes());assert fields['SHA256']==sha
        archive='debian-security' if fields['Package'].startswith('libpcre2') else 'debian'
        entries.append({'package':fields['Package'],'version':fields['Version'],'file':deb.name,'sha256':sha,'url':f'https://deb.debian.org/{archive}/'+fields['Filename']})
    paths={'qemu':['linux-user/elfload.c','target/riscv/translate.c','target/riscv/insn_trans/trans_rvi.c.inc','target/riscv/gdbstub.c','gdbstub/gdbstub.c'],'jolt-current':['common/src/constants.rs','tracer/src/emulator/mod.rs','tracer/src/instruction/ecall.rs','crates/jolt-program/src/image/elf.rs','crates/jolt-program/src/expand/control_flow/ecall.rs','crates/jolt-prover/tests/e2e_matrix.rs','tracer/src/emulator/memory.rs','tracer/src/execution_backend.rs','crates/jolt-witness/src/backend/trace/ram.rs','crates/jolt-kernels/src/optimized/ram_val_check.rs'],'sp1':['crates/core/executor/src/syscall_code.rs','crates/core/executor/src/minimal/ecall.rs','crates/core/executor/src/vm.rs']}
    sources=[]
    for name,files in paths.items():
        repo=base/name;commit=subprocess.check_output(['git','-C',str(repo),'rev-parse','HEAD'],text=True).strip()
        for path in files:
            data=subprocess.check_output(['git','-C',str(repo),'show',f'{commit}:{path}'])
            sources.append({'repository':'https://github.com/'+('qemu/qemu' if name=='qemu' else 'succinctlabs/sp1' if name=='sp1' else 'a16z/jolt'),'commit':commit,'path':path,'upstream_sha256':digest(data),'working_sha256':digest((repo/path).read_bytes())})
    exe=['target/release/magnetar-exec','references/rv64/upstream/qemu/build/qemu-riscv64','references/rv64/upstream/jolt-current/target/release/examples/magnetar_reference','references/rv64/upstream/jolt-current/target/release/examples/magnetar_verify']
    toolenv=os.environ.copy();toolenv.update(CARGO_HOME='/home/agent/.cargo',RUSTUP_HOME='/home/agent/.rustup')
    report={'debian_packages':entries,'source_files':sources,'jolt_cargo_lock_sha256':digest((base/'jolt-current/Cargo.lock').read_bytes()),'rustc':subprocess.check_output(['/home/agent/.cargo/bin/rustc','-Vv'],text=True,env=toolenv),'hardware':{'platform':platform.platform(),'machine':platform.machine(),'cpuset':sorted(os.sched_getaffinity(0))},'executables':{p:digest((ROOT/p).read_bytes()) for p in exe if (ROOT/p).is_file()}}
    (ROOT/'references/rv64/evidence/sources.json').write_text(json.dumps(report,indent=2)+'\n')
    print('SOURCE_IDENTITIES',len(sources),'DEBIAN_PACKAGES',len(entries))
if __name__=='__main__':main()
```
