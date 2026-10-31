#!/usr/bin/env python3
import pathlib,re,json,sys,statistics
p=pathlib.Path(__file__).resolve().parent;label=sys.argv[1] if len(sys.argv)>1 else 'buffered'
rows=[]
for line in (p/(label+'-warm.stderr')).read_text().splitlines():
 if '[audit-metrics]' not in line:continue
 # Labels may carry extra fields (e.g. s=149); preserve full label.
 m=re.search(r'scope=(\S+) label=(.+?) wall_ns=(\d+) cpu_ns=(\d+|UNKNOWN) hwm_kib=(\d+|UNKNOWN)',line)
 if m:rows.append(dict(scope=m[1],label=m[2],wall_ns=int(m[3]),cpu_ns=int(m[4]) if m[4]!='UNKNOWN' else None,hwm_kib=int(m[5]) if m[5]!='UNKNOWN' else None))
summary=[]
for scope in ['c3','mpcs']:
 for tag in dict.fromkeys(r['label'] for r in rows if r['scope']==scope):
  rr=[r for r in rows if r['scope']==scope and r['label']==tag]
  # Each coarse C3 label appears once per repeat. Nested labels may recur
  # in G/ROM/RAM0; do not merge those distinct instances into a headline.
  if scope=='c3':rr=rr[1:]
  summary.append(dict(scope=scope,label=tag,count=len(rr),wall_ms=statistics.median(r['wall_ns'] for r in rr)/1e6,
                      cpu_ms=statistics.median(r['cpu_ns'] for r in rr)/1e6 if all(r['cpu_ns'] is not None for r in rr) else None,
                      max_process_hwm_kib=max(r['hwm_kib'] for r in rr)))
(p/(label+'-stages.json')).write_text(json.dumps({'raw':rows,'summary':summary},indent=2))
for r in summary:
 if r['scope']=='c3':print(f"{r['label']} | {r['wall_ms']:.6f} | {r['cpu_ms']:.6f} | {r['max_process_hwm_kib']}")
print('STAGES_SEPARATED_COARSE_AND_NESTED')
