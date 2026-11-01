#!/usr/bin/env python3
"""Standalone numerical replay from plain artifacts or fenced Knowledge pages."""
import base64
import csv
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import sys
import types

ROOT=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parent

def read(name):
    p=ROOT/name
    if p.is_file():return p.read_text()
    p=Path(str(p)+'.md')
    s=p.read_text();return s.split('\n```',1)[1].split('\n',1)[1].rsplit('\n```',1)[0]

def data(name):return json.loads(read(name))
def sha(b):return hashlib.sha256(b).hexdigest()

def module(name):
    m=types.ModuleType(name);m.__file__=str(ROOT/(name+'.py'))
    sys.modules[name]=m;exec(compile(read(name+'.py'),m.__file__,'exec'),m.__dict__)
    return m

model=module('model')
account=module('account')
analysis=module('analyze')

# Snapshot exactness and source-derived constants are checked before models.
freeze=data('freeze.json')
for original,item in freeze['source_files'].items():
    content=read(item['snapshot'])
    if item['snapshot'].endswith('.json'):
        d=json.loads(content);assert d['source_sha256']==item['sha256']
    else:
        assert sha(content.encode())==item['sha256']
layout=read('source/layout.rs');params_source=read('source/params.rs')
for literal in ['pub const FETCH_FIXED_W: u32 = 214;', 'pub const ALU_WIDTH: u32 = 1743;',
                'SegId::Tape => 69,', 'assert_eq!(a_ram, 30,']:
    assert literal in layout
for literal in ['pub const QUERIES: usize = 149;', 'pub const LOG_INV_RATE: u32 = 3;',
                'bytes += 32u64 << p.dims.last().expect("nonempty schedule").0;']:
    assert literal in params_source

# Ported schedule must match the retained checked native schedule at every n.
for line in read('baseline/checked-params.jsonl').splitlines():
    p=json.loads(line);m=model.params(p['n'])
    assert m['dims']==p['dims'] and m['queries']==p['queries']
    assert m['log_inv_rate']==p['log_inv_rate']

t=gzip.decompress(base64.b64decode(read('baseline/inherited-tape.bin.gz.b64')))
binding=data('baseline/inherited-tape-binding.json')
assert sha(t)==binding['tape_sha256'] and len(t)==binding['tape_bytes']==40316
raw=analysis.tape_counts(t);m=model.tape_shape(20,3)
for x,y in zip(raw,m['sumchecks']):
    assert all(x[k]==y[k] for k in x)
assert m['total_bytes']==len(t)
assert model.tape_shape(20,20)['degree_sum']==1652

# An earlier independently executed native geometry probe is retained as
# calibration. Every component's identity/dimension must match, not just G.
native=read('baseline/native-old-geometry.txt')
reference=model.registry(20,3)
seen=[]
for i,code,ll in re.findall(r'COMPONENT index=(\d+) code=(\d+) log_bits=(\d+)',native):
    seen.append((int(i),int(code),int(ll)))
assert seen==[(c['component_index'],c['code'],c['log_len']) for c in reference['components']]
assert 'component_bits='+str(reference['component_volume_bits']) in native
assert all(x['byte_identical'] for x in data('baseline/source-identity.json'))

negative=0
for bad in [t[:-1],t+b'\0', t[:32]+struct.pack('<I',8)+t[36:]]:
    try:analysis.tape_counts(bad)
    except (ValueError,IndexError,struct.error):negative+=1
    else:raise AssertionError('degraded tape accepted')

totals=[]
for name in ['before','after','inherited-e20']:
    s=data('baseline/'+name+'-stages.json')
    leaves=list(csv.DictReader(io.StringIO(gzip.decompress(base64.b64decode(
        read('baseline/'+name+'-leaves.csv.gz.b64'))).decode())))
    pos=0;cc={}
    for row in leaves:
        assert int(row['offset'])==pos
        pos+=int(row['bytes']);cc[row['codec']]=cc.get(row['codec'],0)+int(row['bytes'])
    assert pos==s['total_bytes']==sum(cc.values())
    assert cc==s['codec_bytes']
    assert 16+sum(4+r['section_bytes'] for r in s['stage_codec_partition'])==pos
    for row in s['stage_codec_partition']:
        assert sum(row['codec_bytes'].values())==row['section_bytes']
        assert row['payload_bytes']+row['inner_framing_bytes']==row['section_bytes']
    totals.append(pos)
assert totals==[489492,504564,905332]

r=model.registry(16,3)
assert (r['components_count'],r['component_volume_bits'],r['G_log_bits'])==(59,455082048,29)
assert model.tape_shape(16,3)['total_bytes']==35564
assert r['G_opening']['dims']==[[16,6],[12,4]]
assert r['G_opening']['total_bytes']==523648
blocks=sorted((c['block_start'],c['block_end']) for c in r['components'])
assert all(a[1]<=b[0] for a,b in zip(blocks,blocks[1:]))
assert sum(b-a for a,b in blocks)==r['component_volume_bits']
assert len({(c['component_index'],c['code'],c['log_len'],c['suffix_len'],c['suffix'])
            for c in r['components']})==len(r['components'])
# Segment subcubes can repeat both code and length (e.g. Alu); suffix/index
# identify them. Only the current auxiliary lookup uses (code, log_len).
extras=[c for c in r['components'] if c['origin']!='segment']
assert len({(c['code'],c['log_len']) for c in extras})==len(extras)
g=data('geometry-e16.json')
assert g['component_volume_bits']==r['component_volume_bits']
assert g['G_opening']==r['G_opening']
assert g['deletion_bound']['remaining_after_tape_scan']>g['deletion_bound']['half_cube_bits']
assert g['PCS_terminal_vs_schedule_MODEL']['literal_terminal_addition_same_schedule_bytes']==262144
assert g['PCS_terminal_vs_schedule_MODEL']['schedule_change_delta_bytes']==-97696
assert g['PCS_terminal_vs_schedule_MODEL']['net_opening_delta_bytes']==164448
registry_rows=list(csv.DictReader(io.StringIO(read('registry-e16.csv'))))
assert len(registry_rows)==59
for saved,computed in zip(registry_rows,r['components']):
    assert all(int(saved[k])==computed[k] for k in ['component_index','code','log_len','volume_bits','suffix_len','suffix'])
print('TAPE_GEOMETRY_RECHECK_PASS tape_e16_MODEL=35564 G_components=59 G_bits=455082048 opening_MODEL=523648 byte_maps=3 degraded='+str(negative))
print('SCOPE actual_new_e16_before=UNKNOWN after=UNKNOWN established_security_bits=0 target=120 dispute_c309bb08b9af=OPEN')
