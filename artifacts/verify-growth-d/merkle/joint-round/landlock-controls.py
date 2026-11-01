#!/usr/bin/env python3
"""Repeat honest/rejection probes with guest ELF reads denied by the kernel."""
from pathlib import Path
import argparse
import json
import shutil
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'representation'))
from measure import command, sha, ROOT

ap = argparse.ArgumentParser()
ap.add_argument('--pair', type=Path, required=True)
ap.add_argument('--before', type=Path, required=True)
ap.add_argument('--after', type=Path, required=True)
ap.add_argument('--out', type=Path, required=True)
a = ap.parse_args()
d = a.out.resolve()
d.mkdir(parents=True, exist_ok=False)
report = {'status':'running','arms':{},'scope':'program-file read-denial, program-free working directory, no soundness theorem claimed'}
for label, blocked in [('before',a.before.resolve()),('after',a.after.resolve())]:
    sub = d / label
    sub.mkdir()
    for name in ['vk.bin','proof.bin','public.json','changed-public.json','changed-proof.bin','other-vk.bin']:
        shutil.copyfile(a.pair.resolve()/label/name,sub/name)
    shutil.copyfile(ROOT/'target/release/magnetar-verify',sub/'verifier')
    (sub/'verifier').chmod(0o755)
    base = ['python3',HERE/'jail-verify.py',blocked,sub/'verifier','--vk','vk.bin','--cycles','32768','--proof','proof.bin','--public','public.json']
    rows = []
    for variant in ['honest','proof','output','key','request']:
        argv = base.copy()
        option = {'proof':('--proof','changed-proof.bin'),'output':('--public','changed-public.json'),'key':('--vk','other-vk.bin'),'request':('--cycles','32767')}.get(variant)
        if option: argv[argv.index(option[0])+1] = option[1]
        result = command(argv,cwd=sub)
        assert 'LANDLOCK_PROGRAM_READ_DENIED' in result['stderr'], result
        assert (result['exit']==0) == (variant=='honest'), result
        rows.append({'variant':variant,**result})
    report['arms'][label] = {'verifier_sha256':sha(sub/'verifier'),'commands':rows}
report['status'] = 'MERKLE_LANDLOCK_CONTROLS_PASS'
(d/'receipt.json').write_text(json.dumps(report,indent=2)+'\n')
print(report['status'])
