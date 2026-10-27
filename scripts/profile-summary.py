#!/usr/bin/env python3
"""Reconcile raw receipts; emit exclusive intervals and non-additive parents.

Baseline CPU/RSS at stderr arrival are estimates with /proc clock tick and
pipe-scheduling uncertainty. Instrumented snapshots are at call sites. Sampled
RSS maxima are lower bounds, not true stage peaks. VmHWM is always cumulative.
"""
import argparse
import bisect
import hashlib
import json
import math
from pathlib import Path
import re
import struct

TOP = ['guest_exec','build_vs','prove_vs','twist_regs','twist_ram','tape','scan','state',
       'shift','store','shout','assemble','pcs','rom_open','ram0_open','serialize']
CORE = re.compile(r'^\[c3-timing\]\s+(\S+)\s+(start|[0-9.]+)')


def finite(v):
    return isinstance(v, (int, float)) and math.isfinite(v)


def summarize(path, trace_path):
    path = Path(path)
    start = json.loads((path/'start.json').read_text())
    result = json.loads((path/'result.json').read_text())
    assert result['returncode'] == 0, 'process incomplete/failed'
    assert result['wall_s'] > 0 and finite(result['cpu_s'])
    trace = json.loads(Path(trace_path).read_text())
    def output_path(flag):
        recorded=Path(result['outputs'][flag]['path'])
        local=path.parent/recorded.name
        return local if local.exists() else recorded
    proof = output_path('--proof').read_bytes()
    assert hashlib.sha256(proof).hexdigest() == result['outputs']['--proof']['sha256']
    public_bytes=output_path('--public').read_bytes()
    assert hashlib.sha256(public_bytes).hexdigest() == result['outputs']['--public']['sha256']
    public=json.loads(public_bytes)
    assert public['output'] == trace['output'], 'census/public output mismatch'
    for k in ['wall_s','cpu_s','user_cpu_s','system_cpu_s','process_maxrss_kib']:
        assert finite(result[k]) and result[k] >= 0, f'invalid total {k}'
    _, _, log_t, retired = struct.unpack('<4I', proof[:16])
    assert (1 << log_t) == trace['padded'] and retired == trace['retired'], 'trace/header mismatch'
    assert trace['virtual_before_padding'] < trace['first_halted_row_inclusive'] <= trace['padded']
    assert trace['virtual_before_padding'] > trace['padded']//2, 'not a true scale workload'
    def normalize_observation(s):
        if s:
            # The first collector version encoded missing zombie VmRSS/VmHWM
            # as zero. Preserve its raw data; represent those unread boundaries
            # as UNKNOWN, never as observed zero resident memory.
            for k in ['rss_kib','cumulative_hwm_kib']:
                if s.get(k)==0:s[k]=None
                assert s.get(k) is None or (finite(s[k]) and s[k]>0), 'invalid RSS observation'
        return s
    samples = [normalize_observation(json.loads(s)) for s in (path/'samples.jsonl').read_text().splitlines()]
    times = [s['monotonic_ns'] for s in samples]
    events = [json.loads(s) for s in (path/'events.jsonl').read_text().splitlines()]
    prof = [json.loads(e['line'].split('] ',1)[1]) for e in events if e['line'].startswith('[profile-mark] ')]
    work = [json.loads(e['line'].split('] ',1)[1]) for e in events if e['line'].startswith('[profile-work] ')]
    rows = []

    def row(label, a, b, callsite):
        w = (b['monotonic_ns']-a['monotonic_ns'])/1e9
        cpu = (b['cpu_ns']-a['cpu_ns'])/1e9 if callsite else b['cpu_s']-a['cpu_s']
        ss = samples[bisect.bisect_left(times,a['monotonic_ns']):bisect.bisect_right(times,b['monotonic_ns'])]
        rss = [s['rss_kib'] for s in ss]+[a.get('rss_kib'),b.get('rss_kib')]
        rss = [r for r in rss if r is not None]
        sampled_times=[a['monotonic_ns']]+[s['monotonic_ns'] for s in ss]+[b['monotonic_ns']]
        assert w >= 0 and cpu >= 0 and all(finite(v) for v in [w,cpu])
        return dict(label=label, wall_s=w, cpu_s=cpu, cpu_per_wall=cpu/w if w else None,
                    rss_start_kib=a.get('rss_kib'),rss_end_kib=b.get('rss_kib'),
                    sampled_local_max_kib=max(rss) if rss else None, samples=len(ss),
                    sample_max_gap_s=max((y-x)/1e9 for x,y in zip(sampled_times,sampled_times[1:])),
                    observed_threads_sampled_max=max([s['threads'] for s in ss]+[a.get('threads',0),b.get('threads',0)]),
                    cumulative_hwm_end_kib=b.get('cumulative_hwm_kib'),
                    observed_threads_end=b.get('threads'), work_units={'padded_virtual_rows':trace['padded']},
                    callsite_snapshot=callsite)

    if prof:
        assert all(all(finite(s[k]) and s[k]>=0 for k in ['monotonic_ns','cpu_ns','rss_kib','cumulative_hwm_kib','threads']) for s in prof), 'invalid call-site snapshot'
        assert {'build_vs','pcs','rom_open','ram0_open'} <= {w.get('stage') for w in work}, 'missing work counters'
        traced=[w for w in work if 'virtual_before_padding' in w]
        assert len(traced)==1 and all(traced[0][k]==trace[k] for k in ['retired','virtual_before_padding','padded']), 'work/census mismatch'
        assert prof[0]['label'] == 'cli_start' and prof[-1]['label'] == 'cli_write', 'missing endpoint'
        labels=[s['label'] for s in prof]
        assert all(k in labels for k in TOP), 'missing required stage'
        rows=[row(b['label'],a,b,True) for a,b in zip(prof,prof[1:])]
        top=[]
        end_labels=['cli_preprocess']+TOP+['cli_proof_return','cli_wire','cli_self_verify','cli_write']
        last=prof[0]
        for mark in prof[1:]:
            if mark['label'] in end_labels:
                # Internal v_* marks nest inside CLI self verify, not new parents.
                top.append(row(mark['label'],last,mark,True))
                last=mark
        captured_wall=sum(r['wall_s'] for r in rows)
        captured_cpu=sum(r['cpu_s'] for r in rows)
    else:
        core=[]
        for e in events:
            m=CORE.match(e['line'])
            if m and not m[1].startswith(('vs:', 'shift:')):
                s=normalize_observation(e['observation'])
                assert s, 'missing process observation'
                core.append(dict(s,label=m[1], native_wall_delta_s=None if m[2]=='start' else float(m[2])))
        assert core and all(k in [s['label'] for s in core] for k in TOP)
        rows=[row(b['label'],a,b,False) for a,b in zip(core,core[1:])]
        for r,b in zip(rows,core[1:]): r['native_wall_delta_s']=b['native_wall_delta_s']
        top=[]
        last=core[0]
        for mark in core[1:]:
            if mark['label'] in TOP or mark['label'].startswith('v_'):
                top.append(row(mark['label'],last,mark,False))
                last=mark
        captured_wall=sum(r['wall_s'] for r in rows)
        captured_cpu=sum(r['cpu_s'] for r in rows)
    assert captured_wall <= result['wall_s']+.02 and captured_cpu <= result['cpu_s']+.05
    for r in rows+top:
        units=r['work_units']
        if r['label'] in ['guest_exec','build_vs']:
            units.update(retired_instructions=trace['retired'],virtual_before_padding=trace['virtual_before_padding'])
        if r['label'] in ['serialize','cli_proof_return','cli_wire','cli_self_verify','cli_write'] or r['label'].startswith('v_'):
            units['proof_bytes']=len(proof)
        if r['label']=='cli_write':units['public_bytes']=len(public_bytes)
        if r['label'] in ['build_vs','prove_vs']:
            for w in work:
                if w.get('stage')=='build_vs':units.update({k:v for k,v in w.items() if k!='stage'})
        if r['label']=='pcs' or r['label'].startswith('pcs:'):
            for w in work:
                if w.get('stage')=='pcs':units.update({k:v for k,v in w.items() if k!='stage'})
        if r['label'] in ['rom_open','ram0_open']:
            for w in work:
                if w.get('stage')==r['label']:units.update({k:v for k,v in w.items() if k!='stage'})
    return dict(schema='magnetar-stage-profile-v1', trace=trace, provenance=start, totals=result,
                declared_workers=start['env'].get('MAGNETAR_THREADS','UNKNOWN'), work_measurements=work,
                method='callsite_process_clock' if prof else 'stderr_arrival_proc_estimates',
                exclusive_intervals=rows, parents_nonadditive=top,
                reconciliation=dict(captured_wall_s=captured_wall,captured_cpu_s=captured_cpu,
                                    unmarked_wall_s=result['wall_s']-captured_wall,
                                    unmarked_cpu_s=result['cpu_s']-captured_cpu),
                semantics='Sum exclusive_intervals once. Parents overlap their children; never add both. RSS local max is sampled lower bound including boundaries. VmHWM is cumulative process high water. Baseline /proc CPU has 1/CLK_TCK resolution and arrival latency; native wall deltas come from independent core clock only.')


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('receipt'); p.add_argument('trace'); p.add_argument('--out',required=True)
    a=p.parse_args()
    s=summarize(a.receipt,a.trace)
    Path(a.out).write_text(json.dumps(s,indent=2,allow_nan=False)+'\n')
    print('PROFILE COMPLETE',s['method'],s['trace']['padded'])
