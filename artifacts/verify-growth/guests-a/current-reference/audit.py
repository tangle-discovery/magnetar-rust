#!/usr/bin/env python3
"""Validate matrix completeness/bytes and prove degraded reports are rejected."""
import copy
import json
from pathlib import Path
from qemu_abi import HERE, sha


def validate(rows, fixtures, seeds, pass_key):
    assert len(rows) == len(fixtures)*len(seeds), 'missing/extra rows'
    seen=set()
    for r in rows:
        key=(r['guest'],r['seed_hex'])
        assert key not in seen, 'duplicate row'
        seen.add(key)
        assert r['guest'] in fixtures and r['seed_hex'] in seeds.values()
        assert r['elf_sha256'] == fixtures[r['guest']]['elf_sha256']
        expected,observed=r['expected_hex'],r['observed_hex']
        assert isinstance(expected,str) and expected and len(expected)%2==0
        assert isinstance(observed,str) and observed and len(observed)%2==0
        assert bytes.fromhex(expected).hex() == expected
        assert bytes.fromhex(observed).hex() == observed
        assert expected == observed, 'byte mismatch'
        if 'model_hex' in r:
            assert r['model_hex']==expected, 'model mismatch'
        assert r[pass_key] is True and not r.get('error')
    return True


def main():
    seeds=json.loads((HERE/'seeds.json').read_text())
    fixtures=json.loads((HERE/'fixtures.json').read_text())
    rows=json.loads((HERE/'run/results.json').read_text())
    generated=json.loads((HERE/'semantics-run/fixtures.json').read_text())
    semantics=json.loads((HERE/'semantics-run/results.json').read_text())
    assert len(fixtures)==15 and len(generated)==55
    for item in list(fixtures.values())+list(generated.values()):
        assert sha(bytes.fromhex(item['elf_hex']))==item['elf_sha256']
    validate(rows,fixtures,seeds,'pass_')
    validate(semantics,generated,seeds,'pass')
    # Recover actual observed output from retained debugger ABI actions, not
    # from a summary's self-reported pass field.
    for folder,rs in [('run',rows),('semantics-run',semantics)]:
        for row in rs:
            sn=next(k for k,v in seeds.items() if v==row['seed_hex'])
            log=HERE/folder/'logs'/f"{row['guest']}.{sn}.jsonl"
            events=[json.loads(l) for l in log.read_text().splitlines()]
            assert events[0]['elf_sha256']==row['elf_sha256']
            assert events[0]['seed_hex']==row['seed_hex']
            assert events[0]['command'][events[0]['command'].index('-cpu')+1]=='rv64i'
            observed=''.join(e['append_hex'] for e in events if 'append_hex' in e)
            assert observed==row['observed_hex']
            assert sum(e.get('halt') is True for e in events)==1
            assert events[-1]['success'] is True and events[-1]['output_hex']==observed
    mutations=[]
    bad=copy.deepcopy(rows);bad.pop();mutations.append(('missing-row',bad))
    bad=copy.deepcopy(rows);bad[0]['observed_hex']='00';mutations.append(('wrong-output-typed-pass',bad))
    bad=copy.deepcopy(rows);bad[0]['expected_hex']='';mutations.append(('blank',bad))
    bad=copy.deepcopy(rows);bad[0]['observed_hex']=float('nan');mutations.append(('nan',bad))
    bad=copy.deepcopy(rows);bad[0]['observed_hex']='SOLVED';mutations.append(('verdict-as-output',bad))
    bad=copy.deepcopy(rows);bad[0]['elf_sha256']='0'*64;mutations.append(('wrong-elf',bad))
    for label,bad in mutations:
        try:
            validate(bad,fixtures,seeds,'pass_')
        except (AssertionError,ValueError,TypeError):
            print('CANARY_REJECTED '+label)
        else:
            raise AssertionError('validator accepted '+label)
    print(f'RV64I_AUDIT {len(rows)}/{len(rows)} guests; {len(semantics)}/{len(semantics)} semantics; 6/6 canaries rejected')

if __name__=='__main__':main()
