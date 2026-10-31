#!/usr/bin/env python3
"""Recompute the diagnostic receipt from native logs; asserts no security theorem."""
import hashlib, json, re, os
from pathlib import Path

P = Path(os.environ.get('PCS_J_OUT', Path(__file__).resolve().parent)).resolve()
LABELS = {'guest_exec','build_vs','pcs:build_g','pcs:pack','pcs:commit','prepare_pcs','prove_vs','twist_regs','twist_ram','tape','scan','state','shift','store','shout','assemble','pcs:batch','pcs:ringswitch','pcs','rom_open','ram0_open','serialize'}
def stages(directory):
    prev=None; rows=[]
    for line in (P/directory/'events.jsonl').read_text().splitlines():
        e=json.loads(line); m=re.match(r'\[c3-timing\]\s+(\S+)\s+',e['line'])
        if not m or m[1] not in LABELS or not e.get('snapshot'): continue
        s=e['snapshot']
        if prev:
            wall=s['wall_s']-prev['wall_s']; cpu=s['cpu_s']-prev['cpu_s']
            rows.append(dict(stage=m[1],wall_s=wall,cpu_s=cpu,cpu_per_wall=cpu/wall if wall else None,rss_kib_end=s['rss_kib'],hwm_kib_cumulative=s['hwm_kib_cumulative']))
        prev=s
    assert {r['stage'] for r in rows} == LABELS-{'guest_exec'}
    return rows
def digest(path):return hashlib.sha256((P/path).read_bytes()).hexdigest()
def phases(path):
    out={}
    for line in (P/path).read_text().splitlines():
        if line.startswith('PHASE '):
            out[line.split()[1]]={k:float(v) for k,v in re.findall(r'(\w+)=([0-9.]+)',line)}
    return out
assert digest('proof-e14.bin') == digest('repeat-proof-e14.bin')
assert digest('public-e14.json') == digest('repeat-public-e14.json')
matrix={m:phases(f'final-matrix-20-{m}.log') for m in ['material','stream']}
roots=[]; proofs=[]
for mode in matrix:
    data=(P/f'final-matrix-20-{mode}.log').read_text()
    assert 'terminal=7/7 honest=1/1' in data
    roots.append(re.search(r'root=(.+)',data)[1])
    proofs.append(re.search(r'PROOF (.+)',data)[1])
assert roots[0]==roots[1] and proofs[0]==proofs[1]
assert 'PASS=14 FAIL=0 SKIP=0' in (P/'selfcheck-final.log').read_text()
assert 'test result: ok. 3 passed; 0 failed' in (P/'mosaic-e2e.log').read_text()
assert 'test pcs::tests::prepared_pcs_early_vs_roundtrip_and_rejections ... ok' in (P/'prepared-rejections.log').read_text()
for b in ['batch-22-25','batch-24-25','batch-24-20']:
    assert 'REJECT batch_round,ring_s=2/2 honest=2/2' in (P/(b+'.log')).read_text()
geo=(P/'geometry-a6-t20.log').read_text()
comps=[(int(a),int(b),int(c),int(d)) for a,b,c,d in re.findall(r'COMP code=(\d+) log_bits=(\d+) bits=(\d+) packed_bytes=(\d+)',geo)]
assert len(comps)==59
groups={'virtual_segments':comps[:11],'direct_segments':comps[11:28],'tape_aux':comps[28:41],'fetch_onehot':comps[41:42],'register_twist_aux':comps[42:49],'ram_twist_aux':comps[49:56],'scan_aux':comps[56:]}
group_bytes={k:sum(x[3] for x in v) for k,v in groups.items()}
summary=dict(status='unsafe-baseline diagnostics; PCS redesign gains UNKNOWN',baseline='9d14b0f33acc65b8ab4d87ec9168eb95f94e58ed',native_runs={k:dict(final=json.loads((P/k/'final.json').read_text()),stages=stages(k)) for k in ['true-e14','repeat-e14']},matrix_n20=matrix,geometry_e20_group_bytes=group_bytes,geometry_e20_active_bytes=sum(group_bytes.values()),geometry_e20_packed_g_bytes=1<<30,geometry_e20_encoded_bytes=8<<30,sha256=dict(proof_e14=digest('proof-e14.bin'),public_e14=digest('public-e14.json')),tape_copy=phases('tape-e14.log'),unknowns=['full2^20 timings on this worker','independent same-workload remeasurement','DRAM hardware traffic/perf counters','PCS extractability theorem under concrete transcript','whole-system soundness and noninteractive loss'])
(P/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
print('PCS_DIAGNOSTICS_VALIDATED honest/rejection controls executed; gains UNKNOWN')
print(json.dumps({'geometry_e20_group_bytes':group_bytes,'active_bytes':sum(group_bytes.values()),'repeat':[(r['stage'],round(r['wall_s'],3),round(r['cpu_s'],3)) for r in summary['native_runs']['repeat-e14']['stages']]}))
