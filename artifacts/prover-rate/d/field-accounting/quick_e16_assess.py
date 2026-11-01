#!/usr/bin/env python3
"""Strict e16 current-source stage accounting; inherited e20 ruler unchanged."""
import copy
import importlib.util
import json
import math
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'artifacts/prover-rate/d/field-accounting'
STAGES='guest_exec build_vs prepare_pcs prove_vs twist_regs twist_ram tape scan state shift store shout assemble pcs_total serialize'.split()

def number(v):
    if isinstance(v,bool) or not isinstance(v,(int,float)) or not math.isfinite(v) or v<0:
        raise ValueError('missing/nonfinite/nonpositive observation')
    return v

def reconcile(meta,final,events,samples,trace,freeze):
    assert meta['source']==freeze['source_commit']
    assert meta['binary']['sha256']==freeze['release_binaries']['magnetar-prove']
    assert meta['inputs'][0]['sha256']==freeze['program_sha256']
    assert meta['inputs'][1]['sha256']==freeze['seed_sha256']
    assert final['complete'] is True and final['exit_code']==0
    elapsed=number(final['elapsed_s']);cpu=number(final['cpu_s']);peak=number(final['rss_kib_lifetime_peak'])
    assert elapsed and cpu and peak
    assert trace['records']==65536 and trace['log_t']==16 and trace['active_micro_rows']>32768
    assert trace['active_micro_rows']+trace['halted_rows']==65536
    assert number(trace['retired_rv64i'])>0
    bounds=[];last=0
    for e in events:
        wall=number(e['wall_s']);assert last<=wall<=elapsed;last=wall
        m=re.match(r'^\[c3-timing\]\s+(\S+)\s+',e['line'])
        if m and m[1] in STAGES:bounds.append((m[1],wall,number(e['snapshot']['cpu_s'])))
    assert [x[0] for x in bounds]==STAGES
    samples=samples+[e['snapshot'] for e in events if e.get('snapshot')]
    for s in samples:
        for k in ['wall_s','cpu_s','rss_kib','threads']:number(s[k])
        assert s['wall_s']<=elapsed
    rows=[];prev_wall=prev_cpu=0
    for label,wall,current_cpu in bounds+[('cli_tail_selfverify_io',elapsed,cpu)]:
        assert current_cpu>=prev_cpu
        window=[s for s in samples if prev_wall<=s['wall_s']<=wall];assert window
        dw,dc=wall-prev_wall,current_cpu-prev_cpu
        rows.append({'stage':label,'wall_s_arrival':dw,'cpu_s_sampled':dc,
                     'cpu_us_per_tracecycle':dc*1e6/65536,
                     'rss_kib_sampled_peak':max(s['rss_kib'] for s in window),
                     'observed_cpu_parallelism':dc/dw if dw else None,
                     'threads_max_observed':max(s['threads'] for s in window)})
        prev_wall,prev_cpu=wall,current_cpu
    assert math.isclose(sum(r['wall_s_arrival'] for r in rows),elapsed,rel_tol=1e-12)
    assert math.isclose(sum(r['cpu_s_sampled'] for r in rows),cpu,rel_tol=1e-12)
    return {'status':'QUICK_E16_RELEASE_ACCOUNTING_COMPLETE','source':meta['source'],
            'binary_sha256':meta['binary']['sha256'],'wall_s':elapsed,'cpu_s':cpu,
            'trace':trace,'kernel_peak_rss_kib':peak,'stages':rows,
            'scope':'one clean uninstrumented e16 diagnostic; no warmup/median; no hardware normalization or established full-system security',
            'paper_rate_for_this_e16_fibonacci_workload':'UNKNOWN'}

def main():
    def read(p):return json.loads(p.read_text())
    p=OUT/'release/native'
    values=[read(p/'meta.json'),read(p/'final.json'),
            [json.loads(x) for x in (p/'events.jsonl').read_text().splitlines()],
            [json.loads(x) for x in (p/'samples.jsonl').read_text().splitlines()],
            read(OUT/'trace.json'),read(OUT/'freeze.json')]
    result=reconcile(*values)
    controls=[]
    for label,mutate in [
        ('stale source',lambda v:v[0].__setitem__('source','stale')),
        ('instrumented binary',lambda v:v[0]['binary'].__setitem__('sha256','0'*64)),
        ('wrong input',lambda v:v[0]['inputs'][1].__setitem__('sha256','0'*64)),
        ('wrong bucket',lambda v:v[4].__setitem__('records',1048576)),
        ('missing stage',lambda v:v[2].clear()),
        ('partial',lambda v:v[1].__setitem__('complete',False)),
        ('NaN CPU',lambda v:v[1].__setitem__('cpu_s',float('nan'))),
    ]:
        v=copy.deepcopy(values);mutate(v)
        try:reconcile(*v)
        except (AssertionError,ValueError,KeyError):controls.append(label)
        else:raise AssertionError('degraded receipt passed: '+label)
    result['degraded_controls_rejected']=controls
    (OUT/'release/assessment.json').write_text(json.dumps(result,indent=2,allow_nan=False)+'\n')
    print('QUICK_E16_RELEASE_ACCOUNTING_COMPLETE')

if __name__=='__main__':main()
