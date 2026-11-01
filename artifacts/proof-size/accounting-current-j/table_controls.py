#!/usr/bin/env python3
"""Validate exported tables against retained proof bytes; reject malformed tables."""
import copy
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import account as a


def validate(data, table, native_geometry):
    def integer(value, name):
        a.need(type(value) is int and value >= 0, 'nonnegative integer required: '+name)
        return value
    for key in ['proof_bytes','log_t','T','retired','requested_cycles']:
        integer(table[key],key)
    a.need(table['proof_bytes'] == len(data), 'proof length')
    a.need(table['proof_sha256'] == hashlib.sha256(data).hexdigest(), 'proof digest')
    a.need(table['T'] == 1 << table['log_t'], 'trace geometry')
    a.need(table['sum_to_length'] is True, 'missing exact coverage')
    for key in ['proof_KiB','proof_KB']:
        divisor = 1024 if key == 'proof_KiB' else 1000
        a.need(type(table[key]) in (int,float) and table[key] == len(data)/divisor, 'invalid unit conversion')
    pos, counts = 0, Counter()
    for leaf in table['leaves']:
        for key in ['start','end','bytes']:
            integer(leaf[key],key)
        a.need(leaf['start'] == pos and leaf['end'] > pos and leaf['bytes'] == leaf['end']-pos, 'leaf gap/overlap')
        pos = leaf['end']
        counts[leaf['kind']] += leaf['bytes']
    a.need(pos == len(data), 'leaf coverage')
    a.need(set(table['categories']) == set(counts), 'category inventory')
    for kind, n in table['categories'].items():
        integer(n,kind)
        a.need(n == counts[kind], 'category sum')
    a.need(sum(counts.values()) == len(data), 'category total')
    expected = a.parse(data,copy.deepcopy(native_geometry))
    for key in ['format','proof_bytes','proof_KiB','proof_KB','log_t','T','retired','requested_cycles','sections','categories','leaves','geometry','sum_to_length']:
        a.need(table[key] == expected[key], 'raw-proof/table mismatch: '+key)
    return True


def main():
    mode = sys.argv[1] if len(sys.argv)>1 else 'current-small'
    folder = a.BASE/mode
    good = a.account(folder/'receipt.json')
    data = (folder/'proof.bin').read_bytes()
    assert validate(data,good,good['geometry'])
    rows = []
    def case(name, mutate):
        bad = copy.deepcopy(good)
        mutate(bad)
        try:
            validate(data,bad,good['geometry'])
        except (a.Reject,KeyError,TypeError,ValueError,OverflowError):
            rows.append({'control':name,'result':'REJECT'})
            return
        raise AssertionError('malformed table accepted: '+name)
    for key in ['proof_bytes','sections','categories','leaves','geometry','proof_sha256','sum_to_length']:
        case('missing '+key,lambda t,k=key:t.pop(k))
    for value in [None,True,float('nan'),float('inf'),-1,0.5,'457220']:
        case('invalid integer '+repr(value),lambda t,v=value:t.update(proof_bytes=v))
    case('NaN units',lambda t:t.update(proof_KiB=float('nan')))
    case('wrong proof digest',lambda t:t.update(proof_sha256='0'*64))
    case('missing category',lambda t:t['categories'].pop('hash'))
    case('category one byte missing',lambda t:t['categories'].update(hash=t['categories']['hash']-1))
    case('NaN category',lambda t:t['categories'].update(hash=float('nan')))
    case('bool category',lambda t:t['categories'].update(hash=True))
    case('leaf gap',lambda t:t['leaves'][1].update(start=t['leaves'][1]['start']+1))
    case('leaf overlap',lambda t:t['leaves'][1].update(start=t['leaves'][1]['start']-1))
    case('missing last leaf',lambda t:t['leaves'].pop())
    case('field128 classified as field256',lambda t:next(x for x in t['leaves'] if x['kind']=='field128').update(kind='field256'))
    case('missing requested budget',lambda t:t['sections'].pop(0))
    case('stale ten-section framing',lambda t:t['categories'].update(file_framing=56))
    case('section size wrong',lambda t:t['sections'][1].update(bytes=t['sections'][1]['bytes']+4))
    case('missing G range',lambda t:t['geometry']['opening_ranges'].pop('G'))
    case('opening boundary wrong',lambda t:t['geometry']['opening_ranges']['G'].__setitem__(1,t['geometry']['opening_ranges']['G'][1]+1))
    case('wrong native path-node count',lambda t:t['geometry']['G'].update(native_path_nodes=0))
    case('stale T',lambda t:t.update(T=t['T']*2))
    result={'honest_bound':'PASS','count':len(rows),'controls':rows,'verdict':'MALFORMED_TABLE_CONTROLS_PASS'}
    (folder/'table-controls.json').write_text(json.dumps(result,indent=2)+'\n')
    print('MALFORMED_TABLE_CONTROLS_PASS',len(rows),'degraded tables rejected')


if __name__ == '__main__':
    main()
