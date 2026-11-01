#!/usr/bin/env python3
"""Independent measurement of root's saved 258-retirement terminal pair.

Consumes immutable original files in artifacts/root-d; never proves again.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

HERE=Path(__file__).resolve().parent
BYTES=HERE.parents[1]
ROOT=HERE.parents[4]

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def dump(p,d):
    p.write_text(json.dumps(d,indent=2)+'\n')

def main():
    commands=[]
    def run(label,argv,cwd=ROOT,expect=0):
        argv=[str(x) for x in argv];start=time.monotonic()
        result=subprocess.run(argv,cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        (HERE/(label+'.log')).write_bytes(result.stdout)
        commands.append(dict(label=label,argv=argv,cwd=str(cwd),exit_code=result.returncode,
            expected_exit=expect,elapsed_s=time.monotonic()-start,log=label+'.log'))
        dump(HERE/'commands.json',commands)
        assert result.returncode==expect,(label,result.returncode,result.stdout.decode())
        return result.stdout
    run('source-mpcs-identity',['git','diff','--exit-code','442edfa','40cb0bb','--','crates/mpcs/src/params.rs','crates/mpcs/src/evalarg.rs'])
    sources={'before':ROOT/'artifacts/root-d/baseline/current-binding',
             'after':ROOT/'artifacts/root-d/post-terminal/matched-binding'}
    ns={'__name__':'account_module'};exec(compile((BYTES/'account.py').read_text(),'account.py','exec'),ns)
    adapter={'__name__':'adapter'};exec(compile((BYTES/'continuation/account_terminal.py').read_text(),'adapter.py','exec'),adapter)
    seed=sources['before']/'input.bin';elf=ROOT/'guests/fibonacci.elf'
    trace=json.loads(run('trace',[BYTES/'continuation/native_receipt',elf,seed,'8192']))
    dump(HERE/'trace.json',trace)
    assert (trace['retired_rv64i'],trace['padded_micro_rows'],trace['halted_rows'],trace['mosaic_log_bits'])==(258,512,254,22)
    rows={}
    for case,source in sources.items():
        if case=='after':adapter['install'](ns)
        params_path=BYTES/('params.jsonl' if case=='before' else 'continuation/current-params.jsonl')
        params={str(x['n']):x for x in map(json.loads,params_path.read_text().splitlines())}
        b=(source/'proof.bin').read_bytes();vk=(source/'vk.bin').read_bytes()
        d=ns['account'](b,vk,22,params)
        dump(HERE/(case+'-anatomy.json'),d)
        # Calibrate the accounting parser on degraded actual inputs.
        for label,bad in [('truncated',b[:-1]),('trailing',b+b'\0'),('magic',b'FAIL'+b[4:])]:
            try:ns['account'](bad,vk,22,params)
            except (ValueError,IndexError):pass
            else:raise AssertionError('degraded '+case+' '+label+' accepted')
        receipt=json.loads((source/'receipt.json').read_text())
        for name in ['proof.bin','vk.bin','input.bin','public.json']:
            assert sha(source/name)==receipt['hashes'][name]
        gates=json.loads((ROOT/'artifacts/root-d'/('baseline' if case=='before' else 'post-terminal')/'gates-receipt.json').read_text())
        verifier=BYTES/('continuation/e20/frozen-verify' if case=='before' else 'continuation/current-verify')
        verify=[verifier,'--vk',source/'vk.bin','--cycles','8192','--proof',source/'proof.bin','--public',source/'public.json']
        run(case+'-honest',verify,cwd=HERE)
        cmd=verify.copy();cmd[6]=source/'modified.bin';run(case+'-modified-prefix',cmd,cwd=HERE,expect=1)
        pub=json.loads((source/'public.json').read_text());pub['output']='00'+pub['output'][2:]
        dump(HERE/(case+'-wrong-output.json'),pub)
        cmd=verify.copy();cmd[8]=HERE/(case+'-wrong-output.json');run(case+'-wrong-output',cmd,cwd=HERE,expect=1)
        cmd=verify.copy();cmd[4]='8191';run(case+'-wrong-budget',cmd,cwd=HERE,expect=1)
        cmd=verify.copy();cmd[2]=BYTES/'continuation/e20/vk.bin';run(case+'-wrong-key',cmd,cwd=HERE,expect=1)
        rows[case]=dict(source=receipt['source_commit'],input_hex=receipt['input_hex'],
            original_files={name:dict(path=str((source/name).relative_to(ROOT)),sha256=sha(source/name),bytes=(source/name).stat().st_size)
                for name in ['proof.bin','vk.bin','input.bin','public.json','modified.bin','receipt.json']},
            original_binary_sha256={name:receipt['hashes'][name] for name in ['magnetar-prove','magnetar-verify','magnetar-preprocess']},
            original_host=gates['host'],original_platform=gates['platform'],original_cpu=gates['cpu'],
            original_rustc=gates['rustc'],original_compiler_file_sha256='UNKNOWN; original root gate receipt gives version/commit, not compiler-file digest',
            original_cgroup=gates['cgroup'],replay_verifier_path=str(verifier.relative_to(ROOT)),
            replay_verifier_sha256=sha(verifier),total_bytes=d['total_bytes'],Mosaic=d['sections'][-1]['bytes'],
            framing=d['framing_bytes'],leaves=len(d['leaves']),trace=trace)
    before,after=rows['before'],rows['after']
    assert before['input_hex']==after['input_hex']=='1e4d995c752dd3888a5f6dfabe648af6a5b40ed2fb52f046d0ce6a0d03d7c2da'
    assert (sources['before']/'public.json').read_bytes()==(sources['after']/'public.json').read_bytes()
    assert (sources['before']/'input.bin').read_bytes()==(sources['after']/'input.bin').read_bytes()
    assert json.loads((sources['before']/'public.json').read_text())['program']==sha(elf)
    for commit in ['fcb98c5','442edfa']:
        data=subprocess.check_output(['git','show',commit+':guests/fibonacci.elf'],cwd=ROOT)
        assert hashlib.sha256(data).hexdigest()==sha(elf)
    bd=json.loads((HERE/'before-anatomy.json').read_text());ad=json.loads((HERE/'after-anatomy.json').read_text())
    section=lambda d:{x['name']:x['bytes'] for x in d['sections']}|{'frame':d['framing_bytes']}
    delta={k:section(ad)[k]-v for k,v in section(bd).items()}
    assert before['total_bytes']==489492 and after['total_bytes']==504564
    assert delta['Mosaic']==15072 and sum(delta.values())==15072
    assert all(v==0 for k,v in delta.items() if k!='Mosaic')
    compiler=run('replay-compiler',['rustc','-Vv']).decode()
    report=dict(cases=rows,elf=dict(path='guests/fibonacci.elf',sha256=sha(elf),bytes=elf.stat().st_size),
        requested_cycles=8192,retired_rv64i=258,padded_micro_rows=512,halted_rows=254,
        delta_bytes=15072,section_delta=delta,terminal_oracle_bytes=sum(x['bytes'] for x in ad['leaves'] if 'disclosed_terminal_oracle' in x['label']),
        replay_host=dict(affinity=sorted(os.sched_getaffinity(0)),cgroup={n:(Path('/sys/fs/cgroup')/n).read_text() for n in ['cpu.max','memory.max','cpuset.cpus.effective']}),
        replay_compiler=dict(identity=compiler,compiler_file_sha256=sha(Path(shutil.which('rustc')).resolve())),
        replay_geometry_diagnostic=dict(binary_sha256=sha(BYTES/'continuation/native_receipt'),source_sha256=sha(BYTES/'native_receipt.rs')),
        scope='source-bound byte cost and local verifier controls only; no speed or codec gain; original after verifier hash differs from fresh same-code replay binary',
        security_bits_established=0,security_bits_target=120,dispute='c309bb08b9af remains open')
    dump(HERE/'report.json',report)
    print('ROOT_MATCHED_BYTES_PASS before=489492 after=504564 delta=15072 all_Mosaic native_controls=10 degraded=6')

if __name__=='__main__':
    main()
