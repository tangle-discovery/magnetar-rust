#!/usr/bin/env python3
"""Audit recorded native-cohort consistency; this never certifies soundness.

Accepts a JSON file or its single-fenced-block Knowledge page. Native replay
still requires rebuilding the frozen source and running the genuine ladder.
"""
import base64
import hashlib
import gzip
import json
import math
from pathlib import Path
import re
import statistics
import sys

def read_json(path):
    text = Path(path).read_text()
    if text.startswith('```json\n'):
        text = text.split('```json\n',1)[1].rsplit('\n```',1)[0]
    if text.startswith('```base64\n'):
        encoded=text.split('```base64\n',1)[1].rsplit('\n```',1)[0].strip()
        text=gzip.decompress(base64.b64decode(encoded,validate=True)).decode()
    return json.loads(text)

def audit(data):
    meta, rows, matched, raw = (data[k] for k in ['cohort','rows','matched_verification','raw'])
    assert meta['production_commit'] == 'fd909fff791cc5c74f3c8ec2fed7466c5755d2d3'
    assert meta['production_crates_tree'] == '5ebbcfd7c62e73d6032fe44a2de5624e99f5b83a'
    assert matched['source_commit'] == meta['source_commit']
    assert matched['uname'] == meta['uname'] and matched['cpu_max'] == meta['cpu_max']
    assert [r['exponent'] for r in rows] == [12,14,16,18,20]
    assert [r['exponent'] for r in matched['rows']] == [12,14,16,18,20]
    assert len(data['instruction_census']['rows']) == 5
    for row, timing, census in zip(rows,matched['rows'],data['instruction_census']['rows']):
        e=row['exponent']; prefix=f'e{e}/'
        assert row['source_commit'] == meta['source_commit']
        assert row['requested'] == 2**e and row['proof_log_t'] == e
        assert 2**(e-1) < row['retired'] <= row['requested']
        assert row['retired'] == timing['retired'] == census['retired']
        assert row['honest_accept'] and row['output_matches_reference'] and all(row['rejections'].values())
        assert 0 < row['vk_bytes'] <= 4096 and row['proof_bytes'] > 0
        elf=base64.b64decode(data['final_elfs'][str(e)]['base64'],validate=True)
        assert hashlib.sha256(elf).hexdigest() == row['guest_sha256']
        cal=data['guest_calibration'][str(e)]
        assert cal['retired'] == row['retired'] and cal['elf_sha256'] == row['guest_sha256']
        geometry=raw[prefix+'geometry-after.stdout']
        assert f'proof\tretired={row["retired"]}\trequested={row["requested"]}\tlog_t={e}' in geometry
        assert f'a1\tlog_t={e}\tsource_blocks=16\tpcs_claims=19\trounds={e}\tdegree=4\twire_bytes={688+160*e}' in geometry
        before=raw[prefix+'geometry-before.stdout']
        assert re.search(r'geometry[^\n]+',geometry).group() == re.search(r'geometry[^\n]+',before).group()
        assert re.search(r's1\trows=\d+\tnnz=\d+',geometry).group() == re.search(r's1\trows=\d+\tnnz=\d+',before).group()
        if meta.get('shape','fibonacci-scale') == 'fibonacci-scale':
            assert 's1\trows=4349\tnnz=15731' in geometry
        wall=[]; cpu=[]
        for i in range(5):
            rec=json.loads(raw[prefix+f'matched-cold-{i}.json'])
            assert rec['returncode'] == 0
            wall.append(rec['wall_s']*1000); cpu.append((rec['user_s']+rec['system_s'])*1000)
        assert wall == timing['verify_cli_samples_ms']
        assert cpu == timing['verify_core_samples_ms']
        assert statistics.median(wall) == timing['verify_cli_ms']
        assert statistics.median(cpu) == timing['verify_core_ms']
        warm=[float(x) for x in re.findall(r'\[verify-warm\].*? ([0-9.]+) ms ACCEPT',raw[prefix+'matched-warm.stderr'])]
        assert len(warm) == 7 and warm == timing['verify_warm_samples_ms']
        assert statistics.median(warm[1:]) == timing['verify_warm_ms']
        controls=timing['program_free_controls']
        assert {'honest','input','output','key','key-core','request'} <= controls.keys()
        assert sum(k.startswith('proof-') for k in controls) >= 10
        for name, rec in controls.items():
            assert rec['returncode'] != 125
            assert (rec['returncode'] == 0) == (name == 'honest')
            assert 'PROGRAM_READ_DENIED' in raw[prefix+'barrier-'+name+'.stderr']
        assert timing['readbarrier_calibration']['returncode'] == 125
        assert 'guest readable inside barrier' in raw[prefix+'barrier-calibration.stderr']
    assert data['checks']['build']['returncode'] == 0
    assert data['checks']['selfcheck']['returncode'] == 0
    assert 'PASS=14 FAIL=0 SKIP=0' in data['checks']['selfcheck']['stdout']
    assert data['checks']['tests']['returncode'] == 0
    summaries=re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored',data['checks']['tests']['stdout'])
    assert summaries and sum(int(s[0]) for s in summaries) >= 260 and all(int(s[1]) == 0 for s in summaries)
    first,last=matched['rows'][0],matched['rows'][-1]
    retirement=last['retired']/first['retired']
    wall=last['verify_cli_ms']/first['verify_cli_ms']
    warm=last['verify_warm_ms']/first['verify_warm_ms']
    proofs=[b['proof_bytes']/a['proof_bytes'] for a,b in zip(rows,rows[1:])]
    assert all(math.isfinite(x) and x > 0 for x in [retirement,wall,warm,*proofs])
    assert retirement >= 256 and max(wall,warm) <= 8 and max(proofs) <= 2
    return dict(exact_commit=meta['source_commit'],production_commit=meta['production_commit'],
                retired_ratio=retirement,cli_growth=wall,warm_growth=warm,proof_ratios=proofs,
                tests_passed=sum(int(s[0]) for s in summaries))

def main():
    data=read_json(sys.argv[1])
    result=audit(data)
    if '--proof-dir' in sys.argv:
        directory=Path(sys.argv[sys.argv.index('--proof-dir')+1])
        for row in data['rows']:
            e=row['exponent']
            if e == 12:
                names=[f'e{e}-proof.bin.b64.md']
            elif (directory/f'e{e}-proof.bin.gz.b64.md').exists():
                names=[f'e{e}-proof.bin.gz.b64.md']
            else:
                names=sorted(p.name for p in directory.glob(f'e{e}-proof.bin.gz.part*.b64.md'))
                assert names == [f'e{e}-proof.bin.gz.part{i}.b64.md' for i in range(len(names))] and names
            encoded=''.join((directory/name).read_text().split('```base64\n',1)[1].rsplit('\n```',1)[0].strip() for name in names)
            blob=base64.b64decode(encoded,validate=True)
            if e != 12: blob=gzip.decompress(blob)
            assert len(blob) == row['proof_bytes']
            assert hashlib.sha256(blob).hexdigest() == row['proof_sha256']
        print('RECORDED_PROOF_BYTES_MATCH 5')
    if '--calibrate' in sys.argv:
        for mutation in ['missing-rung','nonfinite','padded','stale','failed-control']:
            bad=json.loads(json.dumps(data))
            if mutation == 'missing-rung': bad['rows'].pop()
            if mutation == 'nonfinite': bad['matched_verification']['rows'][-1]['verify_cli_ms']=float('nan')
            if mutation == 'padded': bad['rows'][-1]['retired']=10
            if mutation == 'stale': bad['cohort']['production_commit']='stale'
            if mutation == 'failed-control': bad['matched_verification']['rows'][-1]['program_free_controls']['output']['returncode']=0
            try: audit(bad)
            except (AssertionError,KeyError): continue
            raise AssertionError('degraded cohort accepted: '+mutation)
        print('RECORDED_RULER_CALIBRATION_PASS five degraded cohorts refused')
    print('RECORDED_COHORT_CONSISTENT '+json.dumps(result,sort_keys=True))

if __name__ == '__main__': main()
