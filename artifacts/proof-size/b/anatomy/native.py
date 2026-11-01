#!/usr/bin/env python3
"""Reproduce small exact-source ledger and native controls; never prove e20 scale."""
import hashlib
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[3]
spec = importlib.util.spec_from_file_location('ledger', HERE/'ledger.py')
ledger = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ledger)
ledger.codec.ROOT = ROOT
ENV = {**os.environ, 'MAGNETAR_THREADS':'8','RAYON_NUM_THREADS':'8',
       'RUSTC_WRAPPER':'', 'PATH':'/opt/cache/cargo/bin:'+os.environ['PATH']}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    out = HERE/'current-e12'
    out.mkdir(exist_ok=True)
    elf = ROOT/'guests/scale/bin/fibonacci-scale.e12.elf'
    shutil.copyfile(HERE/'inherited07/input.bin',out/'input.bin')
    seed = out/'input.bin'
    cmds = []
    def run(argv, label, expected=0):
        start = time.monotonic()
        with (HERE/(label+'.log')).open('w') as f:
            result = subprocess.run(list(map(str,argv)),cwd=ROOT,env=ENV,stdout=f,stderr=subprocess.STDOUT)
        row = {'argv':list(map(str,argv)),'exit':result.returncode,
               'wall_seconds':time.monotonic()-start,'log':label+'.log'}
        cmds.append(row)
        (HERE/'native-progress.json').write_text(json.dumps(cmds,indent=2)+'\n')
        if (result.returncode == 0) != (expected == 0):
            raise RuntimeError(row)
    bins = ROOT/'target/release'
    run([bins/'magnetar-preprocess','--program',elf,'--vk',out/'vk.bin'],'small-preprocess')
    run([bins/'magnetar-prove','--program',elf,'--input',seed,'--cycles','4096',
         '--proof',out/'proof.bin','--public',out/'public.json'],'small-prove')
    parsed = ledger.inspect(out/'proof.bin',out/'vk.bin')
    calibration = ledger.controls(out/'proof.bin',out/'vk.bin',False,parsed)
    (out/'ledger.json').write_text(json.dumps(parsed,indent=2)+'\n')
    (out/'calibration.json').write_text(json.dumps(calibration,indent=2)+'\n')
    controls = ledger.codec.controls(out,4096,ENV)
    (out/'native-controls.json').write_text(json.dumps(controls,indent=2)+'\n')
    run([bins/'examples/anatomy_b',elf,seed,'4096'],'trace-f1b9fcf-e12')
    # Compatibility check of the old07 proof with today's source and native ELF.
    old = HERE/'inherited07'
    run([bins/'magnetar-verify','--vk',old/'vk.bin','--cycles','1048576',
         '--proof',old/'proof.bin','--public',old/'public.json'],'old07-current-honest')
    run(['cargo','test','--release','--offline','--locked','-p','mprove',
         '--test','memwire256_props','--test','memwire_stages256_props'],'codec-invariant-tests')
    run(['bash','scripts/selfcheck.sh'],'selfcheck')
    run(['python3','scripts/check-current-binding.py','--out',HERE/'current-binding',
         '--seed',seed.read_bytes().hex()],'current-binding-driver')
    run(['python3','scripts/reference-fips.py','--out',HERE/'fips.json'],'fips-driver')
    binding = json.loads((HERE/'source-binding.json').read_text())
    for row in binding['source_hashes']:
        assert sha(ROOT/row['path']) == row['f1b9fcf_sha256'], row['path']
    result = {'production_source':'f1b9fcf3122136e84f94ad21f80607b042316412',
              'artifact_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
              'production_source_hashes_match':True,
              'hardware_receipt':'runtime-checkin.json','commands':cmds,
              'native_hashes':{p.name:sha(p) for p in [bins/'magnetar-prove',bins/'magnetar-verify',
                                                    bins/'magnetar-preprocess',bins/'examples/anatomy_b']},
              'compiler':subprocess.check_output(['rustc','-Vv'],env=ENV,text=True),
              'elf_sha256':sha(elf),'seed_hex':seed.read_bytes().hex(),
              'small_proof_bytes':parsed['total_bytes'],'small_mosaic_bytes':parsed['Mosaic_bytes'],
              'small_proof_sha256':sha(out/'proof.bin'),
              'small_native_invocations':len(controls),
              'small_native_rejections':sum(r['exit']>0 for r in controls),
              'current_e20_bytes':'UNKNOWN: waiting for prover-rate frozen f1b9fcf proof',
              'security_target_bits':120,'security_established_bits':0,
              'verdict':'NATIVE_SMALL_LEDGER_PASS',
              'scope':'Diagnostic small proof and native controls; no speed or proof-size gain claim; no full-system soundness certificate.'}
    (HERE/'native-receipt.json').write_text(json.dumps(result,indent=2)+'\n')
    print('NATIVE_SMALL_LEDGER_PASS',parsed['total_bytes'],parsed['Mosaic_bytes'])


if __name__ == '__main__':
    main()
