#!/usr/bin/env python3
"""Exercise the real root export against independently degraded native data."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'artifacts/prover-rate/d/field-accounting/root-6d6a'

def main():
    def load(p):return json.loads(p.read_text())
    original=[json.loads(x) for x in (OUT/'counts.jsonl').read_text().splitlines()]
    freeze=load(OUT/'count-freeze.json')
    controls=[]
    with tempfile.TemporaryDirectory(dir=OUT,prefix='export-controls-') as temp:
        temp=Path(temp)
        for name,mutator in [
            ('missing-stage',lambda rows,f:rows.pop(3)),
            ('duplicate-stage',lambda rows,f:rows.insert(3,copy.deepcopy(rows[3]))),
            ('empty-map',lambda rows,f:rows[0].__setitem__('counts',{})),
            ('negative-counter',lambda rows,f:rows[-1]['counts'].__setitem__('k_mul_calls',-1)),
            ('boolean-counter',lambda rows,f:rows[-1]['counts'].__setitem__('k_mul_calls',True)),
            ('overflow',lambda rows,f:rows[-1].__setitem__('overflow',True)),
            ('lost-worker',lambda rows,f:rows[-1]['thread_counts'].pop()),
            ('instrumentation-commit-as-production',lambda rows,f:f.__setitem__('production_source','19d08772')),
            ('different-production-tree',lambda rows,f:f.__setitem__('production_crates_tree','0'*40)),
            ('different-input',lambda rows,f:f.__setitem__('input_sha256','0'*64)),
            ('wrong-trace-rows',lambda rows,f:f.__setitem__('requested_cycles',1048576)),
        ]:
            rows=copy.deepcopy(original);f=copy.deepcopy(freeze);mutator(rows,f)
            snapshots=temp/'counts.jsonl';snapshots.write_text(''.join(json.dumps(x)+'\n' for x in rows))
            fp=temp/'freeze.json';fp.write_text(json.dumps(f))
            cmd=[sys.executable,ROOT/'benches/prover-profile/field_export.py',
                 '--snapshots',snapshots,'--count-freeze',fp,
                 '--timing-stages',OUT/'root-timing/stages.json',
                 '--timing-identity',OUT/'root-timing/identity.json','--out',temp/'export.json']
            p=subprocess.run([str(x) for x in cmd],capture_output=True,text=True)
            assert p.returncode!=0,'degraded native evidence accepted: '+name
            controls.append({'control':name,'exit_code':p.returncode,'stderr':p.stderr})
    good=load(OUT/'counts-root-schema.json')
    assert set(good['stages'])=={r['stage'] for r in load(OUT/'root-timing/stages.json')['stages']}
    assert len(good['stages'])==18 and all(v for v in good['stages'].values())
    assert load(OUT/'core-costs-with-counts.json')['field_count_status']=='MEASURED_SEPARATELY'
    (OUT/'export-controls.json').write_text(json.dumps({'status':'ROOT_FIELD_EXPORT_DEGRADED_CONTROLS_PASS',
         'complete_native_export':'accepted by unmodified root core_costs.summarize',
         'rejected':controls},indent=2)+'\n')
    print('ROOT_FIELD_EXPORT_DEGRADED_CONTROLS_PASS',len(controls))

if __name__=='__main__':main()
