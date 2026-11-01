#!/usr/bin/env python3
"""Reuse the eight frozen native geometry results; price current schedule deltas."""
import json,re,sys,types
from pathlib import Path
from fractions import Fraction as F
here=Path(__file__).resolve().parent
def read(p):
    if not p.exists(): p=Path(str(p)+'.md')
    text=p.read_text()
    if p.suffix=='.md':
        match=re.fullmatch(r'(`{3,})[^\n]*\n(.*)\n\1\s*',text,re.S)
        if not match: raise ValueError('invalid file page '+str(p))
        text=match[2]
    return text
m=types.ModuleType('current_ledger');m.__dict__['__file__']=str(here/'security-ledger-d.py')
exec(compile(read(here/'security-ledger-d.py'),str(here/'security-ledger-d.py'),'exec'),m.__dict__)
old=here.parent/'inherited-337'
native=json.loads(read(old/'native-shapes.json')); prior=json.loads(read(old/'prices.json')); current=json.loads(read(here/'receipt.json'))
rows=[]
for i,capture in enumerate(native):
    d=capture['dimensions'];g=current['geometries'][i];n=d['log_t'];a=d['a_rom'];h=d['log_output']
    assert all(g['geometry'][k]==d[k] for k in ['log_t','log_output','a_rom','log_words_ram'])
    assert d['log_m']==g['derived_layout']['log_m'] and d['pc_alloc']==g['derived_layout']['pc_alloc']
    assert d['mosaic_l']==g['G_bit_cube_log'] and d['component_count']==g['G_component_count']
    assert d['tape']==m.tape_schedules(n,h,d['tape_alloc'])
    for family,aa,dd in [('regs',6,2),('ram',27,3),('scan',1,1)]:
        expected=[[dd+1]*aa+[dd+2]*n]*3+[[dd+1]*(aa+n)]
        assert d[family]==expected,(i,family)
    assert d['shift']==[2]*21+[4]*n and d['store']==[2]*12+[8]*n
    assert d['shout']==[[4]*n,[2]*(n+a+(d['rom_width']-1).bit_length())]
    before=prior['cases'][i]
    old_nonpcs=sum((F(r['numerator'],m.Q-2 if r['domain']=='collision' else m.Q-1 if r['domain']=='nonzero' else m.Q) for key,r in before['rows'].items() if not key.startswith(('G_','ROM_','RAM0_'))),F(0))
    new_nonpcs=sum((m.value(r) for r in g['algebra_rows'] if r['id'].split('.')[0] not in ['G','ROM','RAM0']),F(0))
    assert old_nonpcs==new_nonpcs,(i,'nonPCS subtotal drift')
    openings=[]
    for j,o in enumerate(g['PCS_openings']):
        b=d['pcs'][j];assert o['committed_table_log']==b['n']
        old_dims=[tuple(x) for x in b['dims']];new_dims=[tuple(x) for x in o['dims']]
        unclamped=sum(149*((1<<(nu+(ii>0)))*16+(mu+3)*32) for ii,(mu,nu) in enumerate(old_dims))+96*old_dims[0][0]+32*(len(old_dims)-1)+32
        assert unclamped==b['modeled_bytes']
        old_clamped=m.model(old_dims,149,3)-(32<<old_dims[-1][0])
        new_bytes=m.model(new_dims,149,3)
        openings.append({'opening':o['opening'],'packed_n':b['n'],'frozen_dims':old_dims,'current_dims':new_dims,
          'old_partial_levels':b['partial_levels'],'current_partial_levels':o['partial_levels'],
          'frozen_historical_model_bytes':unclamped,'frozen_wire_formula_with_actual_query_clamp_bytes':old_clamped,
          'current_terminal_inclusive_model_bytes':new_bytes,'modeled_delta_current_vs_frozen_clamped':new_bytes-old_clamped,
          'terminal_bytes_on_frozen_schedule':32<<old_dims[-1][0],'current_terminal_bytes':32<<new_dims[-1][0],
          'scope':'exact source formula, not an executed proof byte comparison or gain; actual query_count already clamped in frozen source'})
    rows.append({'geometry':g['geometry'],'native_all_nonPCS_geometry_matches':True,'nonPCS_algebra_identical':True,
       'old_partial_levels':before['partial_levels'],'current_partial_levels':sum(o['partial_levels'] for o in g['PCS_openings']),
       'old_proximity_bits':before['conditional_paper_proximity_union']['bits'],
       'current_proximity_bits':g['PCS_proximity_union_conditional']['bits'],'openings':openings})
result={'frozen_native_source':'fcb98c5541c7782a44e5a4944f538a75579559dd','frozen_ledger':'3373cd26d79e2dca4863ed59ea97d845568a4a6b','current_protocol_source':'442edfac066b3a0321770fbd220f60770e9b51fd','native_cases_reused':len(rows),'cases':rows,'independent_current_native_execution':'UNKNOWN in successor; predecessor runs are not relabelled','complete_security':'UNKNOWN','established_bits':0,'target_bits':120}
(here/'native-reconciliation.json').write_text(json.dumps(result,indent=2)+'\n')
print('NATIVE_RECONCILIATION_PASS; reused=8; nonPCS_shapes_and_algebra_match; current_schedule_repriced; security=UNKNOWN')
