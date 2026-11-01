#!/usr/bin/env python3
"""Mutate real ledger input; each missing/degraded input must fail closed."""
import copy
import importlib.util
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[3]
OUT=ROOT/'artifacts/proof-size-d/ledger'
spec=importlib.util.spec_from_file_location('ledger_d',ROOT/'scripts/security-ledger-d.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
data=json.loads((OUT/'input-data.json').read_text())
good=m.audit(data,ROOT)
rows=[{'control':'complete_current_input','result':'CHECKED_CONDITIONAL',
       'cases':len(good['cases']),'full':'UNKNOWN'}]
for name,change in [
 ('missing_field',lambda d:d['field_domains']['full'].pop('support_bits')),
 ('embedded_field_substitution',lambda d:d['field_domains']['full'].update(support_bits=128)),
 ('missing_required_term',lambda d:d['unknown_terms'].pop()),
 ('missing_case',lambda d:d['native_shapes'].pop()),
 ('degraded_store_degree',lambda d:d['native_shapes'][0]['dimensions']['store'].__setitem__(-1,6)),
 ('source_excerpt_drift',lambda d:next(iter(d['excerpts'].values())).update(text='')),
 ('degraded_queries',lambda d:d['parameters'].update(queries=148))]:
    d=copy.deepcopy(data);change(d)
    try:
        m.audit(d)
    except (ValueError,KeyError,TypeError) as e:
        rows.append({'control':name,'result':'REJECTED_UNKNOWN','reason':str(e)})
    else:
        raise AssertionError(name+' passed')
(OUT/'calibration-receipt.json').write_text(json.dumps({
    'real_input_controls':rows,'tiny_exact_controls':m.calibrate()},indent=2)+'\n')
print('REAL_INPUT_CONTROLS_PASS 1 complete; 7 degraded/missing refused; whole_system UNKNOWN')
