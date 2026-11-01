#!/usr/bin/env python3
"""Independent receipt completeness and verdict checks; output is data, never executable."""
import json,sys
from pathlib import Path

def check(d):
    assert d['root_base']=='3beff8ef0b8d29ba2d2b2c958db50aa2d28d4312'
    rows={r['id']:r for r in d['cases']};assert len(rows)==len(d['cases'])==74
    expected={}
    for api in ['run_guest','run_guest_with_end','run_guest_from_pc']:
        for n in [6,7,9]:expected[f'execution-{api}-{n}']=int(n==6)
    expected.update({'records-under':1,'records-proof':0,'c3-coordinated':1,'c3-encoded-mutation':1,'audit-coordinated':1,'audit-legacy':1,'c3-legacy-decode':1,'c3-legacy-budgeted':1,'c3-legacy-encoded':1,'audit-prove-0':1,'audit-prove-6':1})
    expected['audit-verify-zero']=1
    for n in [7,9,4294967295]:
        for prefix in ['c3-prove','c3-honest','c3-encoded','audit-prove','audit-honest']:expected[f'{prefix}-{n}']=0
        for prefix in ['c3-wrong-external','audit-wrong-external']:expected[f'{prefix}-{n}']=1
    for n in [0,6,4294967296,18446744073709551615]:
        expected[f'c3-prove-boundary-{n}']=1
        if n!=6:expected[f'c3-verify-boundary-{n}']=1
    for n in ['-1','4294967296']:
        expected[f'cli-c3-prove-{n}-honest']=2
        for engine in ['c3','audit']:expected[f'cli-{engine}-verify-{n}-honest']=2
    for engine in ['c3','audit']:
        expected[f'cli-{engine}-verify-0-honest']=1
        for n in [7,9,4294967295]:expected[f'cli-{engine}-verify-{n}-{engine}-{n}.proof']=0
        expected[f'cli-{engine}-verify-8-honest']=1
        expected[f'cli-{engine}-verify-10-{engine}-changed.proof']=1
    expected.update({'cli-c3-prove-0-honest':1,'cli-c3-prove-6-honest':1,'cli-audit-verify-8-legacy-audit.proof':1,'cli-legacy-c3':1})
    for n in [7,9,4294967295]:expected[f'cli-c3-prove-{n}-honest']=0
    assert set(expected)==set(rows),(set(expected)-set(rows),set(rows)-set(expected))
    for name,code in expected.items():
        row=rows[name];assert int(row['exit'])==code,(name,row)
        assert row['rejection_stage'] and row['interface']
        assert 0<=row['argv_index']<len(d['commands'])
        if code==0 and row['encoded_N'] not in [None,'-']:
            assert int(row['retired'])==7 and int(row['padded'])==8,name
            if row['requested_N'] is not None:assert int(row['encoded_N'])==int(row['requested_N']),name
    for name in ['c3-coordinated','c3-encoded-mutation']:
        assert rows[name]['rejection_stage']=='crypto-VS' and 'RoundSumMismatch' in rows[name]['message']
    assert rows['audit-coordinated']['rejection_stage']=='crypto-FS-index'
    assert len(d['commands'])==27
    assert all(c['exit'] in [0,1,2] for c in d['commands'])
    assert len(d['source_hashes'])==10 and len(d['binary_hashes'])==3
    return True

if __name__=='__main__':
    d=json.loads(Path(sys.argv[1]).read_text());check(d)
    # Calibrate this checker on omitted output, null metadata, altered acceptance,
    # and missing native commands; every degraded receipt must fail.
    for mutate in [lambda x:x['cases'].pop(),lambda x:x['cases'][0].update(exit=0),lambda x:x.update(source_hashes={}),lambda x:x.update(commands=[])]:
        bad=json.loads(json.dumps(d));mutate(bad)
        try:check(bad)
        except (AssertionError,KeyError,IndexError,TypeError,ValueError):pass
        else:raise AssertionError('degraded receipt accepted')
    print('INDEPENDENT_RECEIPT_CHECK_PASS 74 cases; 4 degraded receipts rejected')
