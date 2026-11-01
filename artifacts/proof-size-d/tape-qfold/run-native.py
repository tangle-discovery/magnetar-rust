#!/usr/bin/env python3
"""Bounded native rerun. Build is locked/offline; no proving/profile workload."""
from pathlib import Path
import argparse, hashlib, json, os, platform, shutil, struct, subprocess, time

SEED = '71666f6c642d7631'
ORACLE='4dd28480c426bc68d8fe98699cb6b2304a2ac3ed'

def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def execute(argv, root, out, label, env):
    t = time.monotonic_ns()
    with (out / (label+'.stdout')).open('wb') as stdout, (out / (label+'.stderr')).open('wb') as stderr:
        p = subprocess.Popen(argv, cwd=root, stdout=stdout, stderr=stderr, env=env)
        _, status, usage = os.wait4(p.pid, 0)
        p.returncode = os.waitstatus_to_exitcode(status)
    return {'argv':argv, 'exit':p.returncode, 'elapsed_ns':time.monotonic_ns()-t,
            'user_cpu_s':usage.ru_utime,'system_cpu_s':usage.ru_stime,
            'max_rss_kib':usage.ru_maxrss,'stdout':label+'.stdout','stderr':label+'.stderr'}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--repo',type=Path,default=Path(__file__).resolve().parents[3])
    args=ap.parse_args(); root=args.repo.resolve()
    out=root/'artifacts/proof-size-d/tape-qfold'; out.mkdir(parents=True,exist_ok=True)
    cargo=shutil.which('cargo') or str(Path(os.environ.get('CARGO_HOME','/opt/cache/cargo'))/'bin/cargo')
    rustc=str(Path(cargo).with_name('rustc'))
    env=dict(os.environ, RUSTC=rustc, RUSTC_WRAPPER='')
    env['PATH']=str(Path(cargo).parent)+':'+env.get('PATH','')
    oracle=out/'oracle-4dd28480.rs'
    expected=subprocess.check_output(['git','show',ORACLE+':benches/tape-publicio-pair-reference.rs'],cwd=root)
    assert oracle.read_bytes()==expected,'immutable parent oracle drift'
    cmds=[]
    cmds.append(execute([cargo,'build','--release','--offline','--locked'],root,out,'rebuild-workspace',env))
    assert cmds[-1]['exit']==0,cmds[-1]
    build=[rustc,'--edition=2021','-C','opt-level=3','-C','target-cpu=native','-C','panic=abort',
        'benches/tape-publicio-qfold.rs','--extern','mfield=target/release/libmfield.rlib',
        '-L','dependency=target/release/deps','-o','target/release/tape-publicio-qfold']
    cmds.append(execute(build,root,out,'rebuild-kernel',env)); assert cmds[-1]['exit']==0
    binary='target/release/tape-publicio-qfold'
    oracle_build=[rustc,'--edition=2021','-C','opt-level=3','-C','panic=abort',
        'artifacts/proof-size-d/tape-qfold/oracle-4dd28480.rs','--crate-name','dense_pair_reference',
        '--extern','mfield=target/release/libmfield.rlib','-L','dependency=target/release/deps',
        '-o','target/release/tape-publicio-independent-reference']
    cmds.append(execute(oracle_build,root,out,'peer-oracle-build',env));assert cmds[-1]['exit']==0
    cmds.append(execute(['target/release/tape-publicio-independent-reference','--self-check'],root,out,'peer-oracle-selfcheck',env));assert cmds[-1]['exit']==0
    assert 'DENSE_PAIR_REFERENCE_PASS fixtures=37' in (out/'peer-oracle-selfcheck.stdout').read_text()
    seeds=[SEED,'1','deadbeef01234567']
    totals={'cases':0,'rounds':0,'degraded_rejected':0,'kernel_f256_muls':0,'kernel_f256_adds':0,'independent_cases':0,'independent_rounds':0,'peer_fixture_cases':0}
    for i,seed in enumerate(seeds):
        c=execute([binary,'--self-check','--seed',seed],root,out,f'seed-{i}',env); cmds.append(c)
        assert c['exit']==0
        row=json.loads((out/c['stdout']).read_text())
        assert row['gate']=='qfold dense differential PASS' and row['cases']==384 and row['rounds']==960
        assert row['degraded_rejected']==3265
        assert row['independent_oracle_commit']==ORACLE
        assert (row['independent_cases'],row['independent_rounds'],row['peer_fixture_cases'])==(421,1051,37)
        for key in totals: totals[key]+=row[key]
    micro=[]
    for a,nr in [(0,0),(1,1),(3,17),(5,17),(8,128),(10,512)]:
        c=execute([binary,'--micro','--address-bits',str(a),'--rows',str(nr),'--iterations','5','--seed',SEED],root,out,f'micro-{a}-{nr}',env);cmds.append(c)
        assert c['exit']==0
        row=json.loads((out/c['stdout']).read_text())
        assert row['kind']=='construction microfixture only'
        assert row['result']['counts']['f256_muls']==3*a*nr+(1<<a)
        assert row['result']['counts']['row_events']==a*nr
        micro.append(row)
    generated=out/'random.qfold'
    c=execute([binary,'--generate',str(generated),'--address-bits','5','--rows','17','--seed',SEED],root,out,'generate',env); cmds.append(c); assert c['exit']==0
    c=execute([binary,'--fixture',str(generated)],root,out,'replay-fixture',env);cmds.append(c); assert c['exit']==0
    assert json.loads((out/'generate.stdout').read_text())==json.loads((out/'replay-fixture.stdout').read_text())
    zero='00'*32; one='01'+'00'*31
    challenge=(bytes([2])+bytes(15)+bytes([1])+bytes(15)).hex()
    mixed=f'qfold-v1 1 1\n{zero}\n{one}\n0 {one}\n{challenge}\n'
    (out/'mixed-zero.qfold').write_text(mixed)
    c=execute([binary,'--fixture',str(out/'mixed-zero.qfold')],root,out,'mixed-zero',env);cmds.append(c);assert c['exit']==0
    mixed_out=json.loads((out/'mixed-zero.stdout').read_text())
    assert mixed_out['rounds']==[[zero,one,one]] and mixed_out['finalvalue']!=zero
    invalid=['','qfold-v2 0 0','qfold-v1 1000 0','qfold-v1 0 513','qfold-v1 0 0 ff',mixed+'extra',mixed.replace('0 '+one,'2 '+one),mixed.replace(challenge,'g'*64)]
    for i,s in enumerate(invalid):
        path=out/f'invalid-{i}.qfold';path.write_text(s)
        c=execute([binary,'--fixture',str(path)],root,out,f'invalid-{i}',env);cmds.append(c)
        assert c['exit']==2 and (out/c['stderr']).read_text().startswith('qfold:')
    sources=['artifacts/proof-size-d/tape-qfold/oracle-4dd28480.rs','benches/tape-publicio-qfold.rs','Cargo.lock','Cargo.toml','crates/mfield/Cargo.toml']
    sources+=sorted(str(p.relative_to(root)) for p in (root/'crates/mfield/src').rglob('*') if p.is_file())
    elf=(root/binary).read_bytes()
    assert elf[:4]==b'\x7fELF' and elf[4]==2 and elf[5]==1 and struct.unpack_from('<H',elf,18)[0]==62
    receipt={'kind':'evidence','source_checkout_parent_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip(),
        'source_version_binding':'checkout parent plus exact recorded source SHA256; source content is committed with these receipts','independent_oracle_commit':ORACLE,'independent_oracle_sha256':digest(oracle),'seed':SEED,'seeds':seeds,'compiler':subprocess.check_output([rustc,'-Vv'],text=True),
        'binary':binary,'binary_sha256':digest(root/binary),'binary_bytes':len(elf),'native_elf_machine':62,
        'mfield_rlib_sha256':digest(root/'target/release/libmfield.rlib'),
        'source_sha256':{p:digest(root/p) for p in sources},'fixture_sha256':{'random.qfold':digest(generated),'mixed-zero.qfold':digest(out/'mixed-zero.qfold')},
        'hardware':{'platform':platform.platform(),'cpuinfo':Path('/proc/cpuinfo').read_text().split('\n\n')[0],
          'cpu_max':Path('/sys/fs/cgroup/cpu.max').read_text().strip(),'memory_max':Path('/sys/fs/cgroup/memory.max').read_text().strip(),
          'affinity':sorted(os.sched_getaffinity(0))},'commands':cmds,'totals':totals,'micro':micro,
        'external_invalid_fixtures_rejected':len(invalid),'guest_elf':None,'rv64_retired_instructions':None,'vm_cycles':None,
        'timing_scope':'Instrumented construction and cloning/output-equality overhead; TSC ticks are not CPU cycles; no integrated Tape/profile/byte result',
        'complete_established_bits':0,'target_bits':120,'open_dispute':'c309bb08b9af'}
    (out/'native-receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print('NATIVE_QFOLD_PASS '+json.dumps({'totals':totals,'invalid_rejected':len(invalid),'binary_sha256':receipt['binary_sha256']}))
if __name__=='__main__':main()
