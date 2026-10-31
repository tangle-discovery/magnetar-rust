#!/usr/bin/env python3
"""Exact codec arithmetic checked against real Rust serializer output.

Frozen schedules only. These are not reoptimized whole-proof sizes or timings.
"""
import csv
import json
import statistics
from pathlib import Path

HERE = Path(__file__).resolve().parent


def ligerito_size(dims, s, e=3, digest=32, field=32):
    rows = paths = leaves = 0
    for i, (mu, nu) in enumerate(dims):
        q = min(s, 2**(mu+e))
        rows += q * 2**nu * (16 if i == 0 else field)
        paths += q * (mu+e) * digest
        leaves += 2**(mu+e)
    roots = (len(dims)-1)*digest
    rounds = (3*dims[0][0]+1)*field
    return {'bytes': rows+paths+roots+rounds, 'rows_bytes': rows,
            'paths_bytes': paths, 'roots_bytes': roots, 'rounds_bytes': rounds,
            'tree_digest_storage_bytes': (2*leaves-len(dims))*digest}


def main():
    codec = list(csv.DictReader((HERE/'codec-size.csv').open()))
    seen = 0
    selected = []
    for row in codec:
        dims = [tuple(map(int, pair.split(':'))) for pair in row['dims'].split(';')]
        s = int(row['queries'])
        actual = int(row['actual_codec_bytes'])
        assert ligerito_size(dims, s)['bytes'] == actual, row
        seen += 1
        if s != 149:
            continue
        item = {'n': int(row['log_len']), 'frozen_dims': dims,
                'active_codec_bytes': actual, 'scenarios': []}
        for ss, e, h, f in [(149,3,48,32), (300,3,48,32), (303,3,48,32),
                             (300,3,48,64), (306,3,48,64), (445,3,64,64),
                             (368,2,48,64), (273,4,48,64)]:
            cost = ligerito_size(dims, ss, e, h, f)
            item['scenarios'].append({'queries':ss, 'log_inverse_rate':e,
                'digest_bytes':h, 'field_bytes':f, **cost,
                'delta_from_active':cost['bytes']-actual,
                'status':'hypothetical size only, no soundness certification'})
        selected.append(item)
    times = list(csv.DictReader((HERE/'hash-cost.csv').open()))
    timings = {}
    for row in times:
        timings.setdefault((row['hash'], int(row['input_bytes'])), []).append(
            int(row['total_nanoseconds'])/int(row['iterations']))
    out = {'scope':'codec-checked size formulas and primitive wall time only',
           'codec_fixtures_checked':seen, 'openings':selected,
           'hash_median_nanoseconds':[
               {'hash':h, 'input_bytes':n, 'ns':round(statistics.median(vals),3),
                'replicates':len(vals)} for (h,n),vals in timings.items()],
           'vk_digest_only_bytes':{'active':155,'all_four_digests_384':219,
                                  'all_four_digests_512':283},
           'ring_switch_generic_bytes':[],
           'whole_prover_migration_time':'unknown; not implemented',
           'full_system_security_bits':0}
    for l in [20,34,43]:
        old=32*(256+3*(l-8)+1)
        generic=64*(512+3*(l-9)+1)
        subfield=32*512+64*(3*(l-9)+1)
        out['ring_switch_generic_bytes'].append({'bit_table_log':l,
            'active_F256':old, 'F512_generic':generic,
            'F512_with_head_provably_in_F256':subfield,
            'status':'packing migration formula, not implemented'})
    # Independent degradation checks: count drift and digest width matter.
    d=[(21,6),(18,3),(15,3)]
    assert ligerito_size(d,149,digest=48)['bytes'] > ligerito_size(d,149)['bytes']
    assert ligerito_size(d,300)['bytes'] > ligerito_size(d,149)['bytes']
    out['verdict']='COST_MODEL_OK: exact active codec matches; migration unmeasured'
    print(json.dumps(out,indent=2))


if __name__=='__main__':
    main()
