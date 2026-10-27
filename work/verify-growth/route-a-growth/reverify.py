#!/usr/bin/env python3
"""Independent operator entrypoint for saved proofs; does not regenerate them.
Example: python3 work/verify-growth/route-a-growth/reverify.py --main /path/to/main --rc3 /path/to/rc3
Each path is an exact-source built checkout. New receipts never overwrite originals.
"""
import argparse, datetime, json, pathlib, re, statistics, subprocess
from run_growth import NATIVE, SOURCES, hardware, run, save, sha
ap=argparse.ArgumentParser()
ap.add_argument('--main',type=pathlib.Path,default=SOURCES['main'][1])
ap.add_argument('--rc3',type=pathlib.Path,default=SOURCES['rc3'][1])
ap.add_argument('--points',nargs='+',type=int,default=[12,14,16,18,20])
args=ap.parse_args()
tag=datetime.datetime.now(datetime.timezone.utc).strftime('reverify-%Y%m%dT%H%M%SZ')
out=NATIVE/tag;out.mkdir()
rows=[]
for side,path in [('main',args.main),('rc3',args.rc3)]:
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=path,text=True).strip()==SOURCES[side][0]
    recorded=json.loads((NATIVE/(side+'-source.json')).read_text())
    assert sha(path/'target/release/magnetar-verify')==recorded['binaries']['magnetar-verify']
for k in args.points:
    # Interleave independent process runs between sources at each rung.
    runs={side:[] for side in SOURCES}
    for i in range(6):
        for side,path in [('main',args.main),('rc3',args.rc3)] if i%2==0 else [('rc3',args.rc3),('main',args.main)]:
            d=NATIVE/f'alu-e{k}'/side
            cmd=[path/'target/release/magnetar-verify','--vk',d/'vk.bin','--cycles',1<<k,
                 '--proof',d/'proof.bin','--public',d/'public.json']
            r=run(cmd,out/f'{side}-e{k}-process-{i}')
            if i: runs[side].append(r['wall_ms'])
    for side,path in [('main',args.main),('rc3',args.rc3)]:
        d=NATIVE/f'alu-e{k}'/side
        cmd=[path/'target/release/magnetar-verify','--vk',d/'vk.bin','--cycles',1<<k,
             '--proof',d/'proof.bin','--public',d/'public.json']
        stem=out/f'{side}-e{k}-compute'
        run(cmd,stem,extra={'MAGNETAR_VERIFY_REPEAT':'6'})
        warm=[float(x) for x in re.findall(r'\[verify-warm\] run \d+/6 ([0-9.]+) ms ACCEPT',
                                           pathlib.Path(str(stem)+'.stderr').read_text())]
        assert len(warm)==6
        rows.append({'side':side,'k':k,'process_runs_ms':runs[side],
                     'process_median_ms':statistics.median(runs[side]),'compute_runs_ms':warm,
                     'compute_median_ms':statistics.median(warm[1:])})
save(out/'summary.json',rows)
print(json.dumps({'receipt_directory':str(out),'rows':rows},indent=2))
