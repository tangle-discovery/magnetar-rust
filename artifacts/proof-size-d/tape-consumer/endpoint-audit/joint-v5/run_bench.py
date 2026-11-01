#!/usr/bin/env python3
"""Reproduce the immutable current-source probe and fail-closed endpoint controls."""
import argparse, hashlib, json, os, platform, shutil, struct, subprocess, time
from pathlib import Path

BASE = Path(__file__).resolve().parent
REPO = BASE.parents[4]
SOURCE = 'b776cd79b1ac8262c14a7247151e4d6a79e8a1b1'
RUSTC = '/opt/cache/cargo/bin/rustc'
def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def dump(name, obj): (BASE/name).write_text(json.dumps(obj, indent=2)+'\n')
def command(argv, log, cwd=None, ok=True):
    env=dict(os.environ, RUSTC_WRAPPER='', PATH='/opt/cache/cargo/bin:'+os.environ['PATH'])
    start=time.time(); p=subprocess.run(list(map(str,argv)), cwd=cwd or REPO, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    (BASE/log).write_bytes(p.stdout)
    commands.append(dict(argv=list(map(str,argv)),cwd=str(cwd or REPO),exit=p.returncode,wall_s=time.time()-start,log=log))
    dump('commands.json',commands)
    if ok and p.returncode: raise RuntimeError(f'{log}: exit{p.returncode}: {p.stdout[-1000:]!r}')
    return p
def extract(text,name):
    import re
    m=re.search(r'(?m)^(?:pub(?:\([^)]*\))? )?fn '+name+r'\b',text)
    if not m: raise ValueError(name)
    start=m.start(); i=text.index('{',m.end()); depth=1; j=i+1
    # Mounted source functions contain no braces in string literals that unbalance nesting.
    while depth:
        depth+=(text[j]=='{')-(text[j]=='}');j+=1
    return text[start:j]
def make_elf():
    words=[]
    def setr(rd,v): words.append(((v&4095)<<20)|(rd<<7)|0x13)
    def call(kind): setr(17,kind);words.append(0x73)
    call(1)
    # New small stream: repeated/backward reads are valid, output remains sequential.
    for off in [8,0,31,32,-1,8]: setr(10,off);call(2)
    for value,n in [(0x321,3),(0x456,5),(0x789,2)]: setr(10,value);setr(11,n);call(3)
    setr(10,0);call(93)
    code=b''.join(struct.pack('<I',v) for v in words)
    h=bytearray(120);h[:16]=b'\x7fELF\x02\x01\x01'+bytes(9)
    struct.pack_into('<HHIQQQIHHHHHH',h,16,2,243,1,0x10000,64,0,0,64,56,1,0,0,0)
    struct.pack_into('<IIQQQQQQ',h,64,1,5,120,0x10000,0x10000,len(code),len(code),4)
    return bytes(h)+code
commands=[]
def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--skip-build',action='store_true'); args=ap.parse_args()
    source=BASE/'.candidate-source'
    if not source.exists():
        source.mkdir(); archive=subprocess.Popen(['git','-C',str(REPO),'archive',SOURCE,'Cargo.toml','Cargo.lock','.cargo','vendor','crates','guests/tools','guests/bin'],stdout=subprocess.PIPE)
        q=subprocess.run(['tar','-x','-C',str(source)],stdin=archive.stdout);archive.stdout.close()
        assert archive.wait()==0 and q.returncode==0
    frozen=subprocess.check_output(['git','-C',str(REPO),'ls-tree','-r','--format=%(objectname) %(path)',SOURCE,'--','Cargo.toml','Cargo.lock','.cargo','vendor','crates','guests/tools','guests/bin'],text=True)
    checked=0
    for line in frozen.splitlines():
        blob,path=line.split(' ',1); data=(source/path).read_bytes()
        assert hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()==blob,'immutable source mismatch: '+path
        checked+=1
    dump('source-freeze.json',{'source':SOURCE,'checked_git_blobs':checked,'git_tree':subprocess.check_output(['git','-C',str(REPO),'rev-parse',SOURCE+'^{tree}'],text=True).strip(),'guard':'every extracted source/vendor/guest blob matches immutable git object before build/probe'})
    if not args.skip_build: command(['/opt/cache/cargo/bin/cargo','build','--release','--offline','--locked','-p','mprove'],'build-rerun.log',source)
    text=(source/'crates/mprove/src/memstages.rs').read_text()
    names=['tape_sc_kinds','tape_sc_tabs','tape_sc_num_vars','pow2_i_tab','succ_delta_tab','corner_delta_tab','len_sel_tab','len_zero_hi_tab','lt4_tab','j_bit_tab','i0_delta_tab','pow2_64_tab','i6_zero_tab','i6_32_tab']
    generated='// Exact function extraction from '+SOURCE+'; source SHA256 '+sha(source/'crates/mprove/src/memstages.rs')+'\n'+'\n\n'.join(extract(text,n) for n in names)+'\n'
    (BASE/'source-registry.rs').write_text(generated)
    release=source/'target/release'
    argv=[RUSTC,'--edition=2021','-C','opt-level=3','-C','panic=abort',str(REPO/'benches/tape-publicio-endpoints.rs'),'-L',f'dependency={release}/deps','-o',str(BASE/'native.bin')]
    for lib in ['mfield','mhash','mprove','mvm','marith','msumcheck','mpoly','mpcs']:
        matches=list((release/'deps').glob('lib'+lib+'-*.rlib')); assert len(matches)==1,(lib,matches)
        argv+=['--extern',f'{lib}={matches[0]}']
    command(argv,'probe-build.log')
    (BASE/'input.bin').write_bytes(bytes(range(32)));(BASE/'endpoint-small.elf').write_bytes(make_elf())
    dump('input-images.json',{'seed_hex':bytes(range(32)).hex(),'elf_hex':make_elf().hex(),'requested_retired_ceiling':256,'requested_virtual_rows':256})
    command([BASE/'native.bin',BASE/'endpoint-small.elf',BASE/'tape.bin'],'native.jsonl')
    rows=[json.loads(l) for l in (BASE/'native.jsonl').read_text().splitlines() if l.startswith('{')]
    # One small production full-proof gate; no large proof or operation-counter workload.
    command([release/'magnetar-preprocess','--program',BASE/'endpoint-small.elf','--vk',BASE/'vk.bin'],'preprocess.log')
    command([release/'magnetar-prove','--program',BASE/'endpoint-small.elf','--input',BASE/'input.bin','--cycles','256','--proof',BASE/'proof.bin','--public',BASE/'public.json'],'prove.log')
    verify=[release/'magnetar-verify','--vk',BASE/'vk.bin','--cycles','256','--proof',BASE/'proof.bin','--public',BASE/'public.json']
    command(verify,'verify.log')
    public=json.loads((BASE/'public.json').read_text());public['output']='00'+public['output'][2:]
    (BASE/'wrong-public.json').write_text(json.dumps(public)+'\n')
    rejected=command(verify[:-1]+[BASE/'wrong-public.json'],'wrong-output.log',ok=False)
    assert rejected.returncode!=0
    bad=bytearray((BASE/'proof.bin').read_bytes());bad[len(bad)//2]^=1;(BASE/'bad-proof.bin').write_bytes(bad)
    va=verify.copy();va[va.index('--proof')+1]=BASE/'bad-proof.bin'
    assert command(va,'bad-proof.log',ok=False).returncode!=0
    command([BASE/'native.bin','--full-controls',BASE/'vk.bin',BASE/'public.json',BASE/'proof.bin',BASE/'endpoint-small.elf'],'d4-pcs-rejection.log')
    rows += [json.loads(l) for l in (BASE/'d4-pcs-rejection.log').read_text().splitlines() if l.startswith('{')]
    dump('registry.json',rows)
    stage_log=(BASE/'native.jsonl').read_text();full_log=(BASE/'d4-pcs-rejection.log').read_text()
    for line in ['EXECUTABLE_CPU_PASS','EXECUTABLE_DESIGN_AFFINE_PASS factors=20 rejected=100','EXECUTABLE_TAPE128_PARTS_PASS byte64_len4_valid1=true padding69_to127_zero=true rejected=12','EXECUTABLE_CURRENT_ENDPOINT_PASS scope=padded-stage checked=65 rejected=392']:
        assert line in stage_log,line
    assert 'EXECUTABLE_CURRENT_ENDPOINT_PASS scope=actual-joint-v5-C3 checked=65 rejected=392' in full_log
    assert 'FULL C3 D4 REJECT VIA COMMON PCS' in full_log
    control={'scope':'executable Rust bench; current proof/source endpoints, proposed virtual consumer DESIGN','current_honest_endpoints':130,'current_endpoint_rejections':784,'design_honest_factors':20,'design_rejections':100,'cpu_semantic_rejections':4,'full_tape_metadata_rejections':12,'full_system_knowledge':'UNKNOWN','established_bits':0,'target':120}
    dump('controls.json',control)
    require=command([BASE/'native.bin','--require-production-virtual'],'production-virtual-required.log',ok=False)
    assert require.returncode==2
    files=['source-registry.rs','run_bench.py','native.bin','endpoint-small.elf','input.bin','tape.bin','proof.bin','vk.bin','public.json']
    source_files=['crates/mprove/src/'+x for x in ['memstages.rs','c3.rs','pcs.rs','tape_construction.rs','tape_construction/routed.rs','tape_construction/suffix.rs','protocol3.rs']]+['crates/marith/src/'+x for x in ['s1.rs','s2.rs','layout.rs','trace.rs','cols.rs','visa.rs']]+['crates/mvm/src/'+x for x in ['micro.rs','virt.rs','rom.rs','interp.rs']]
    receipt=dict(endpoint_source_sha256=sha(REPO/'benches/tape-publicio-endpoints.rs'),root_joint_v5_source='6a125d0ce4a2372aa5a624a73ef3a22de7b6c8bb',source_commit=SOURCE, source_files={p:sha(source/p) for p in source_files},artifacts={p:{'sha256':sha(BASE/p),'bytes':(BASE/p).stat().st_size} for p in files},production_binaries={n:sha(release/n) for n in ['magnetar-preprocess','magnetar-prove','magnetar-verify']},rustc=command([RUSTC,'-vV'],'rustc.log').stdout.decode(),hardware=command(['lscpu'],'hardware.log').stdout.decode(),platform=platform.platform(),cpu_max=Path('/sys/fs/cgroup/cpu.max').read_text(),summary=next(x for x in rows if x['type']=='summary'),controls={k:v for k,v in control.items() if k!='outcomes'},production_publicio='ABSENT: optimized current tape preserves existing identities; proposed consumer DESIGN only',full_system_established_bits=0,target_bits=120,NI='UNKNOWN',dispute='c309bb08b9af OPEN',nativeSandboxID='sandbox-63dcce7d571d')
    dump('receipt.json',receipt)
    print('BENCH ENDPOINT PASS joint-v5/b776; actual CPU/Tape/G and DESIGN controls; production virtual binding OPEN')
if __name__=='__main__': main()
