#!/usr/bin/env python3
"""Attribute external marker intervals; never sum independent Rust timers.

The C3 and mspartan timing statics have separate clocks. Top-level external
arrival times partition CLI wall; sub-marks belong to the next top-level mark.
Tick deltas, interval RSS and thread counts are sampled boundary observations.
"""
import json, pathlib, re, statistics
A=pathlib.Path(__file__).resolve().parent/'artifacts'
events=[json.loads(x) for x in (A/'prove/events.jsonl').read_text().splitlines()]
samples=[json.loads(x) for x in (A/'prove/samples.jsonl').read_text().splitlines()]
final=json.loads((A/'prove/final.json').read_text())
top=set('guest_exec build_vs prepare_pcs prove_vs twist_regs twist_ram tape scan state shift store shout assemble pcs rom_open ram0_open serialize'.split())
marks=[]
for e in events:
    m=re.match(r'\[c3-timing\]\s+(\S+)\s+(start|[\d.]+)',e['line'])
    if m:
        e=dict(e,label=m[1],reported_interval_s=None if m[2]=='start' else float(m[2]))
        marks.append(e)
assert marks and len(samples)>10
boundaries=[e for e in marks if e['label'] in top or e['label'].startswith('v_')]
rows=[]; start=0.0; cpu_start=0.0
for e in boundaries:
    stop=e['wall_s']; end=e.get('snapshot')
    ss=[s for s in samples if start<=s['wall_s']<=stop]
    if end: ss.append(end)
    cpu_end=end['cpu_s'] if end else None
    cpu=None if cpu_end is None or cpu_start is None else cpu_end-cpu_start
    wall=stop-start
    label=e['label']
    if label=='guest_exec': label='launch_preprocess_guest_exec'
    if label=='v_parse': label='encode_then_selfverify_parse'
    rows.append({'stage':label,'start_s':start,'end_s':stop,'wall_s_external':wall,
      'cpu_s_sampled_delta':cpu,'cpu_per_wall_sampled':None if cpu is None else cpu/wall,
      'rss_kib_sampled_peak':max((s['rss_kib'] for s in ss),default=None),
      'threads_sampled_peak':max((s['threads'] for s in ss),default=None),
      'samples':len(ss),'reported_top_interval_s':e['reported_interval_s']})
    start=stop; cpu_start=cpu_end
tail=final['elapsed_s']-start
rows.append({'stage':'tail_output_io_exit','start_s':start,'end_s':final['elapsed_s'],'wall_s_external':tail,
 'cpu_s_sampled_delta':None,'cpu_per_wall_sampled':None,'rss_kib_sampled_peak':None,'threads_sampled_peak':None,
 'notes':'No exact final /proc stage endpoint; lifetime wait4 remains separately available'})
gaps=[b['wall_s']-a['wall_s'] for a,b in zip(samples,samples[1:])]
result={'lifetime_wait4':final,'stages':rows,'sample_count':len(samples),
 'sample_interval_s':{'min':min(gaps),'median':statistics.median(gaps),'max':max(gaps)},
 'sampled_cpu_last_s':samples[-1]['cpu_s'],'sampled_peak_rss_kib':max(s['rss_kib'] for s in samples),
 'sampled_peak_threads':max(s['threads'] for s in samples),
 'lifetime_cpu_per_wall':final['cpu_s']/final['elapsed_s'],
 'caveats':['Single diagnostic run, no median/warmup claim.','External stderr line arrival defines attribution, not an exact in-process boundary.',
 'No continuous stage-only peak RSS; VmHWM is cumulative, not stage-only.',
 'CPU tick resolution from meta.json; stage deltas are sampled boundary estimates.',
 'Thread count is extant threads, not active cores. CPU/wall is achieved process parallelism.',
 'C3 and mspartan timers are independent; printed deltas must not be indiscriminately summed.']}
segments=[]; start=0.0; cpu_start=0.0
for i,e in enumerate(marks):
    stop=e['wall_s']; end=e.get('snapshot'); label=e['label']
    owner=label if label in top or label.startswith('v_') else next((x['label'] for x in marks[i+1:] if x['label'] in top or x['label'].startswith('v_')),'unattributed')
    ss=[s for s in samples if start<=s['wall_s']<=stop]
    if end: ss.append(end)
    cpu_end=end['cpu_s'] if end else None
    cpu=None if cpu_end is None or cpu_start is None else cpu_end-cpu_start
    segments.append({'end_marker':label,'owner':owner,'start_s':start,'end_s':stop,'wall_s_external':stop-start,
      'cpu_s_sampled_delta':cpu,'cpu_per_wall_sampled':None if cpu is None else cpu/(stop-start),
      'rss_kib_sampled_peak':max((s['rss_kib'] for s in ss),default=None),
      'threads_sampled_peak':max((s['threads'] for s in ss),default=None),
      'reported_interval_s_independent_timer':e['reported_interval_s']})
    start=stop;cpu_start=cpu_end
result['substage_segments']=segments
(A/'stage-summary.json').write_text(json.dumps(result,indent=2)+'\n')
lines=['stage\twall_s_external\tcpu_s_sampled\tcpu_per_wall\trss_kib_sampled_peak\tthreads_sampled_peak']
for r in rows: lines.append('\t'.join(str(r.get(k)) for k in ['stage','wall_s_external','cpu_s_sampled_delta','cpu_per_wall_sampled','rss_kib_sampled_peak','threads_sampled_peak']))
(A/'stage-summary.tsv').write_text('\n'.join(lines)+'\n')
print('EXTERNAL_STAGE_ATTRIBUTION_COMPLETE')
