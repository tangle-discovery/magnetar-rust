#!/usr/bin/env python3
"""Require all actual VS virtual instances, then independently score their data."""
import csv
import io
import json
from pathlib import Path
import sys

SEGMENTS={'pc','fetch','rs1v','rs2v','rdv','ram_r','ram_wa','ram_wv','shift_out','state_in','state_out'}
NAMES={f'{s}_{c}' for s in SEGMENTS for c in ['honest','changed_value']}
def assess(raw):
    reader=csv.DictReader(io.StringIO(raw),delimiter='\t')
    if reader.fieldnames!=['case','consumer_accept','residual_mismatches']:
        raise ValueError('wrong VS-consumer header')
    rows=list(reader)
    if len(rows)!=22 or {r['case'] for r in rows}!=NAMES:
        raise ValueError('missing or duplicated VS instances')
    for r in rows:
        if r['consumer_accept'] not in ['true','false'] or not r['residual_mismatches'].isdigit():
            raise ValueError('malformed VS observation')
        accepted=r['consumer_accept']=='true' and int(r['residual_mismatches'])==0
        if accepted!=r['case'].endswith('_honest'):
            raise ValueError('incorrect VS consumer instance '+r['case'])
    return {'actual_VS_virtual_instances_honest':11,'changed_values_rejected':11,
            'scope':'real execution, dual SIMD and VS -> consumers -> exact source residual checks; C3/PCS composition pending'}

if __name__=='__main__':
    raw=Path(sys.argv[1]).read_text();result=assess(raw)
    for bad in [raw.replace('changed_value\tfalse','changed_value\ttrue',1),
                '\n'.join(raw.splitlines()[:-1]),raw.replace('\t0','\tNaN',1),'PASS\n']:
        try:assess(bad)
        except (ValueError,TypeError):continue
        raise AssertionError('VS scorer accepted degraded output')
    result['scorer_canaries_rejected']=4
    print(json.dumps(result,sort_keys=True))
