#!/usr/bin/env python3
"""Bundle one completed native cohort, preserving raw commands and diagnostics."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('cohort',type=Path)
    ap.add_argument('--checks',required=True,type=Path)
    ap.add_argument('--selfcheck-returncode',required=True,type=int)
    ap.add_argument('--tests-returncode',required=True,type=int)
    ap.add_argument('--out',required=True,type=Path)
    args=ap.parse_args()
    cohort=args.cohort.resolve(); checks=args.checks.resolve()
    root=Path(__file__).resolve().parents[2]
    data={key:json.loads((cohort/file).read_text()) for key,file in [
        ('cohort','cohort.json'),('rows','rows.json'),('matched_verification','matched-verification.json'),
        ('guest_calibration_placeholder','assessment.json'),('instruction_census','instruction-census.json')]}
    data['assessment']=data.pop('guest_calibration_placeholder')
    data['guest_calibration']={str(e):json.loads((cohort/f'guests/e{e}.json').read_text()) for e in [12,14,16,18,20]}
    data['raw']={str(p.relative_to(cohort)):p.read_text() for p in sorted(cohort.rglob('*'))
        if p.is_file() and p.suffix in ['.stdout','.stderr','.json']}
    data['verifier_inputs']={}
    data['final_elfs']={}
    data['proof_artifacts']={}
    for row in data['rows']:
        e=row['exponent']; argv=row['prove']['argv']; elf=Path(argv[argv.index('--program')+1])
        data['final_elfs'][str(e)]={'sha256':hashlib.sha256(elf.read_bytes()).hexdigest(),
            'base64':base64.b64encode(elf.read_bytes()).decode()}
        rung=cohort/f'e{e}'
        data['verifier_inputs'][str(e)]={name:base64.b64encode((rung/name).read_bytes()).decode() for name in ['vk.bin','seed.bin','public.json']}
        proof=cohort/f'e{e}/proof.bin'
        data['proof_artifacts'][str(e)]={'sha256':hashlib.sha256(proof.read_bytes()).hexdigest(),
            'bytes':proof.stat().st_size,'local_path':str(proof)}
    data['checks']={'build':json.loads((cohort/'build.json').read_text())}
    for name,rc,cmd in [('selfcheck',args.selfcheck_returncode,['bash','scripts/selfcheck.sh']),
                        ('tests',args.tests_returncode,['cargo','test','--offline','--locked','-p','mprove','-p','mpcs'])]:
        data['checks'][name]={'returncode':rc,'argv':cmd,'cwd':str(root),
            'stdout':(checks/f'{name}.stdout').read_text(),'stderr':(checks/f'{name}.stderr').read_text()}
    data['mount_hashes']=json.loads((checks/'mount-hashes.json').read_text())
    data['pack_instrument_commit']=subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip()
    data['memory_events']=Path('/sys/fs/cgroup/memory.events').read_text()
    args.out.write_text(json.dumps(data,indent=2)+'\n')
    print('RECORDED_NATIVE_BUNDLE '+str(args.out))

if __name__=='__main__': main()
