#!/usr/bin/env python3
"""Read native audit output as data; report contract failures independently."""
import argparse, hashlib, json, math, pathlib, re, statistics, struct, sys
R=pathlib.Path(__file__).resolve().parents[3]
O=R/'benches/verify-growth/ladder'
def read(p):return json.loads(pathlib.Path(p).read_text())
def sha(p):return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def median(xs):
    assert xs and all(isinstance(x,(int,float)) and math.isfinite(x) and x>0 for x in xs)
    return statistics.median(xs)
def valid(row):
    return (set(['T','retired','proof_bytes','cold_ms','cpu_ms','warm_ms','rejects','honest']).issubset(row)
            and all(isinstance(row[k],(int,float)) and math.isfinite(row[k]) and row[k]>0 for k in ['T','retired','proof_bytes','cold_ms','cpu_ms','warm_ms'])
            and row['honest'] is True and row['rejects']>=12 and row['T']//2<row['retired']<=row['T'])
def calibrate():
    good=dict(T=4096,retired=3071,proof_bytes=533500,cold_ms=50,cpu_ms=48,warm_ms=46,rejects=12,honest=True)
    assert valid(good)
    for k in ['cold_ms','cpu_ms','warm_ms','retired']:
        for bad in [float('nan'),0,None,'']:
            changed=dict(good);changed[k]=bad;assert not valid(changed)
    for k in good:
        changed=dict(good);del changed[k];assert not valid(changed)
    changed=dict(good,honest=False);assert not valid(changed)
    changed=dict(good,rejects=0);assert not valid(changed)
    print('ASSESSOR CALIBRATION PASS good accepted; missing/NaN/blank/zero/reject/absent-probes refused')

def assess():
    out=[]
    for k in [12,14,20]:
        d=O/f'e{k}';ids=read(d/'identities.json');ind=read(d/'independent.json')
        for n in ['program.elf','input.bin','proof.bin','vk.bin','public.json']:
            assert sha(d/n)==ids['files'][n]['sha256']
        magic,version,logt,ret=struct.unpack_from('<4sIII',(d/'proof.bin').read_bytes())
        assert magic==b'MAGP' and (1<<logt)==1<<k and ret==ind['retired']==ids['retired']
        assert (d/'vk.bin').stat().st_size<=4096
        pub=read(d/'public.json');assert pub['output']==ind['output'] and pub['input']==(d/'input.bin').read_bytes().hex()
        cold=[read(O/f'e{k}-verify-final-cold-{n}.json') for n in range(3)]
        for n,c in enumerate(cold):
            assert c['exit']==0 and isinstance(c['isolation'],dict)
            assert c['executable_sha256']==read(O/'binary-files.json')['target/release/magnetar-verify']
            for path,item in c['input_artifacts'].items():assert sha(path)==item['sha256']
            assert sha(O/f'e{k}-verify-final-cold-{n}.stderr')==c['stderr_sha256']
            log=(O/f'e{k}-verify-final-cold-{n}.stderr').read_text()
            assert 'LANDLOCK ABI 4 forbidden program/source open: EACCES' in log and 'ACCEPT' in log
        warm=(O/f'e{k}-verify-final-warm.stderr').read_text()
        ms=[float(t) for i,t in re.findall(r'run (\d+)/4 ([0-9.]+) ms ACCEPT',warm) if int(i)>1]
        assert len(ms)==3
        rejects=[]
        for p in O.glob(f'e{k}-verify-*.json'):
            if any(x in p.name for x in ['-bad-','-cross-key','-byte-']):
                rec=read(p);assert rec['exit']==1
                reject_log=p.with_suffix('.stderr').read_text()
                assert 'REJECT' in reject_log and 'LANDLOCK ABI 4' in reject_log
                assert sha(p.with_suffix('.stderr'))==rec['stderr_sha256']
                for path,item in rec['input_artifacts'].items():assert sha(path)==item['sha256']
                rejects.append(p.name)
        row=dict(source=read(O/'environment-0.json')['argv'],input_sha256=sha(d/'input.bin'),T=1<<logt,retired=ret,proof_bytes=(d/'proof.bin').stat().st_size,
                 cold_ms=median([v['cold_ms'] for v in cold]),cpu_ms=median([v['cpu_ms'] for v in cold]),warm_ms=median(ms),rejects=len(rejects),honest=True)
        assert valid(row);row['source']=(O/'environment-0.stdout').read_text().strip()
        row['user_ms_samples']=[c['user_ms'] for c in cold];row['system_ms_samples']=[c['system_ms'] for c in cold]
        row['cold_samples']=[c['cold_ms'] for c in cold];row['warm_samples']=ms
        row['cycle_probes']={n:read(O/f'e{k}-verify-cycles-{n}.json')['exit'] for n in [0,1,ret-1,ret,1<<k,(1<<k)+1,1<<(k+1)]}
        out.append(row)
    proof_ratio=out[1]['proof_bytes']/out[0]['proof_bytes'];cold_ratio=out[2]['cold_ms']/out[0]['cold_ms']
    summary={'rows':out,'proof_T4x_ratio':proof_ratio,'cold_T256x_ratio':cold_ratio,'cpu_T256x_ratio':out[2]['cpu_ms']/out[0]['cpu_ms'],
             'warm_T256x_ratio':out[2]['warm_ms']/out[0]['warm_ms'],'proof_bar_pass':proof_ratio<=2,'cold_growth_bar_pass':cold_ratio<=8,
             'cycle_ceiling_binding':'FAIL' if any(r['cycle_probes'][1]==0 or r['cycle_probes'][r['retired']-1]==0 for r in out) else 'PASS',
             'hidden_verdict':'UNKNOWN','scope':'development evidence, fresh process with OS page cache unspecified; Landlock enforced program unreadability, namespace unavailable'}
    (O/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    header='source | input_sha256 | T | retired | proof_bytes | cold_ms | cpu_ms | warm_ms | rejects'
    lines=[header,' | '.join(['---']*9)]
    for r in out:lines.append(' | '.join(str(round(r[k],3)) if isinstance(r[k],float) else str(r[k]) for k in ['source','input_sha256','T','retired','proof_bytes','cold_ms','cpu_ms','warm_ms','rejects']))
    (O/'table.txt').write_text('\n'.join(lines)+'\n')
    print('\n'.join(lines));print(f'AUDIT COMPLETE cycle_ceiling={summary["cycle_ceiling_binding"]} cold_ratio={cold_ratio:.6f} proof_ratio={proof_ratio:.6f} hidden=UNKNOWN')

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--calibrate',action='store_true');a=p.parse_args()
    calibrate()
    if not a.calibrate:assess()
