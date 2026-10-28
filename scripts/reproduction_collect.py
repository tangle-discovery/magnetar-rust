#!/usr/bin/env python3
"""Recompute scale verdicts from native receipts and artifact bytes; fail closed."""
import argparse
import hashlib
import json
from pathlib import Path
import statistics
import subprocess

from reproduction_ladder import SOURCES, SEED, guest, judge, parse_warm
from reproduction_native import clean_env, digest, run, save


def collect(src,work,label,trace):
    src,work=Path(src).resolve(),Path(work).resolve();out=work/label
    commit=subprocess.check_output(['git','-C',str(src),'rev-parse','HEAD'],text=True).strip()
    assert commit==SOURCES[label]
    assert not subprocess.check_output(['git','-C',str(src),'diff','--name-only'],text=True).strip()
    binder=json.loads((out/'binder.json').read_text());assert binder['source']==commit
    assert binder['seed_hex']==SEED and binder['cpus']==[0,1,2,3]
    rows=json.loads((out/'rows.json').read_text());checked=[]
    for row in rows:
        if row['status']!='measured':continue
        k=row['rung'];d=out/f'e{k}';b=(d/'proof.bin').read_bytes()
        blob,gm=guest(k);assert (work/f'generated-addi.e{k}.elf').read_bytes()==blob
        assert int.from_bytes(b[8:12],'little')==row['log2_t']
        assert int.from_bytes(b[12:16],'little')==row['retired_proof']==gm['expected_retired']
        assert json.loads((d/'public.json').read_text())['output']==gm['expected_output']
        assert (d/'vk.bin').stat().st_size<=4096
        for info in row['artifacts'].values():
            p=Path(info['path']);assert p.stat().st_size==info['bytes']
            assert hashlib.sha256(p.read_bytes()).hexdigest()==info['sha256']
        receipt=json.loads((d/'warm.json').read_text());times=parse_warm(receipt)
        assert row['warm_ms']==times and row['median_verify_ms']==statistics.median(times[1:])
        assert receipt['requested_affinity']==[0,1,2,3] and receipt['host_before']['hostname']=='cce9fa6f440f'
        assert receipt['env']['MAGNETAR_THREADS']==receipt['env']['RAYON_NUM_THREADS']=='4'
        assert receipt['landlock_allowlist'] and str(src) not in receipt['landlock_allowlist']
        cold=[json.loads((d/f'cli-{i}.json').read_text()) for i in range(4)]
        assert all(r['returncode']==0 and 'ACCEPT' in r['stderr'] and r['requested_affinity']==[0,1,2,3] for r in cold)
        assert statistics.median(r['cpu_ms'] for r in cold[1:])==row['cpu_ms']
        positions=sorted(set(range(0,len(b),max(len(b)//16,1)))|{0,4,8,12,len(b)-1})
        assert sorted(p['offset'] for p in row['probes'] if p['kind']=='proof_byte_flip')==positions
        assert len(row['probes'])==len(positions)+2
        for p in row['probes']:
            tag='flip-'+str(p['offset']) if p['kind']=='proof_byte_flip' else 'wrong-output' if p['kind']=='wrong_output' else 'cross-key'
            r=json.loads((d/(tag+'.json')).read_text());assert r['returncode']==1 and 'REJECT' in r['stderr']
        native=run([str(Path(trace).resolve()),work/f'generated-addi.e{k}.elf',SEED,str(1<<k)],d,d/'trace',clean_env(),120,[0,1,2,3])
        assert native.get('returncode')==0
        trace_data=json.loads(native['stdout']);assert trace_data['log2_t']==row['log2_t']
        assert trace_data['retired']==row['retired_proof'] and trace_data['output_hex']==gm['expected_output']
        row['native_trace']=trace_data;row['actual_verify_threads_sampled']=max(r['max_threads_sampled'] for r in cold+[receipt])
        checked.append(row)
    result={'source':commit,'source_tree':subprocess.check_output(['git','-C',str(src),'rev-parse','HEAD^{tree}'],text=True).strip(),
            'label':label,'rows':checked,'verdict':judge(checked),'caveat':'local workload-specific scope; no gain claim or external scientific acceptance'}
    save(out/'checked.json',result);print(label+' '+result['verdict'])
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--source',required=True);p.add_argument('--work',required=True)
    p.add_argument('--label',required=True,choices=SOURCES);p.add_argument('--trace',required=True)
    a=p.parse_args();collect(a.source,a.work,a.label,a.trace)
