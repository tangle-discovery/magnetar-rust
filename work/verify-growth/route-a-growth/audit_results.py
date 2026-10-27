#!/usr/bin/env python3
"""Read raw receipts/proofs as data; refuse incomplete/nonfinite measurements.
The measured CLIs never receive this evaluator's expected medians/verdict.
"""
import copy, hashlib, json, math, pathlib, re, statistics, struct, sys
ARM=pathlib.Path(__file__).resolve().parent
NATIVE=ARM/'native'
POINTS=[12,14,16,18,20]
SOURCES={'main':'a19cd9f35a8602ae5b0e06485a71b82483afcb20',
         'rc3':'112c26573e242ca91f60ab1f885e1ca956c6faac'}
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def read(p): return json.loads(p.read_text())
def validate_runs(runs):
    assert len(runs)>=3,'fewer than three measured repetitions'
    assert all(isinstance(x,(int,float)) and math.isfinite(x) and x>0 for x in runs),'invalid timing'
    return statistics.median(runs)
def calibration():
    assert validate_runs([7.,3.,5.])==5.
    for bad in [[],[1.,2.],[float('nan'),2.,3.],[1.,float('inf'),3.],[None,2.,3.],[0.,2.,3.]]:
        try: validate_runs(bad)
        except AssertionError: continue
        raise AssertionError(f'degraded ruler canary accepted: {bad}')
    print('RULER calibration PASS: known median accepted; missing/short/NaN/infinite/blank/zero rejected')
def receipt(stem,expected=0):
    r=read(pathlib.Path(str(stem)+'.receipt.json'))
    assert r['exit_code']==expected,(stem,r['exit_code'])
    for ext in ['stdout','stderr']:
        assert r[ext+'_sha256']==sha(pathlib.Path(str(stem)+'.'+ext)),stem
    validate_runs([r['wall_ms']]*3)
    return r
def audit(native=NATIVE):
    rows=[]
    for k in POINTS:
        d=native/f'alu-e{k}'; w=read(d/'workload.json')
        assert w['padded_T']==1<<k and w['requested_cycles']==1<<k
        assert 1<<(k-1)<w['retired']<=1<<k
        assert w['virtual_executed']<=w['padded_T']
        assert sha(d/'guest.elf')==w['ELF_sha256']
        assert sha(native/'seed.bin')==w['seed_sha256']
        ref=read(d/'independent-reference.json')
        assert ref['output']==ref['model_output']==w['output']
        assert ref['independent_python_RV64I_cycles']==w['retired']
        for side,commit in SOURCES.items():
            out=d/side; result=read(out/'result.json')
            assert result['source']==read(native/(side+'-source.json'))['source']==commit
            proof=(out/'proof.bin').read_bytes(); public=read(out/'public.json')
            _,_,lt,retired=struct.unpack_from('<IIII',proof)
            assert 1<<lt==w['padded_T'] and retired==w['retired']
            assert public['input']==w['seed_hex'] and public['output']==w['output']
            assert sha(out/'proof.bin')==result['proof_sha256']
            assert sha(out/'vk.bin')==result['vk_sha256'] and (out/'vk.bin').stat().st_size<=4096
            receipt(out/'process-warmup')
            process=[receipt(out/f'process-{i}')['wall_ms'] for i in range(1,6)]
            warm_receipt=receipt(out/'compute-repeat')
            assert warm_receipt['extra_env']['MAGNETAR_VERIFY_REPEAT']=='6'
            log=(out/'compute-repeat.stderr').read_text()
            runs=[(int(i),float(t)) for i,t in re.findall(r'\[verify-warm\] run (\d+)/6 ([0-9.]+) ms ACCEPT',log)]
            assert [i for i,_ in runs]==list(range(1,7))
            compute=[t for _,t in runs[1:]]
            pmed,cmed=validate_runs(process),validate_runs(compute)
            assert pmed==result['process_start_median_ms'] and cmed==result['compute_median_ms']
            for probe in ['proof','output','crosskey']: receipt(out/('reject-'+probe),1)
            prove=receipt(out/'prove')
            rows.append({'side':side,'source':commit,'k':k,'requested_cycles':1<<k,
                'retired':retired,'virtual_executed':w['virtual_executed'],'padded_T':1<<lt,
                'proof_bytes':len(proof),'process_median_ms':pmed,'compute_median_ms':cmed,
                'prove_wall_s':prove['wall_ms']/1000,'prove_peak_rss_kib':prove['peak_rss_kib']})
    growth={}
    for side in SOURCES:
        endpoints={r['k']:r for r in rows if r['side']==side}
        ratios={scope:endpoints[20][scope]/endpoints[12][scope] for scope in ['process_median_ms','compute_median_ms']}
        ratios['observed_le_8x']=all(v<=8 for v in ratios.values())
        growth[side]=ratios
    return {'rows':rows,'growth':growth,'independent_remeasurement':'PENDING','full_gate':'UNKNOWN'}
if __name__=='__main__':
    calibration()
    if '--calibration-only' in sys.argv: sys.exit(0)
    try: result=audit()
    except (AssertionError,FileNotFoundError,KeyError,ValueError) as e:
        print(f'UNKNOWN: incomplete or invalid native evidence: {e}');sys.exit(2)
    (NATIVE/'audited-summary.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print('AUDITED_OBSERVATION '+json.dumps(result['growth'],sort_keys=True))
    print('INDEPENDENT_REMEASUREMENT=PENDING FULL_GATE=UNKNOWN')
