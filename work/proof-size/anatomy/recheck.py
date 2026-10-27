#!/usr/bin/env python3
"""Rerun byte accounting and malformed-input checks from published code pages.

Input proofs are fetched byte-for-byte from the committed worker receipt.
Uses an existing ./repo when it has that object, otherwise an isolated fetch.
This does not claim an independent cryptographic soundness verdict.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

REV = '1c4a22cf09cec49f8dfa434f786ad00bc5e11672'
REF = 'refs/disco/magnetar-rust-sandbox-20261027f/sandbox-b61c4add34ff'
URL = 'https://github.com/tangle-discovery/magnetar-rust.git'


def main():
    code=Path(sys.argv[2]).read_text().split('```python\n',1)[1].rsplit('```',1)[0]
    ns={'__name__':'anatomy_recheck_parser'}
    exec(compile(code,sys.argv[2],'exec'),ns)
    with tempfile.TemporaryDirectory(prefix='anatomy-recheck-') as tmp:
        repo=Path('repo')
        check=subprocess.run(['git','-C',str(repo),'cat-file','-e',REV],capture_output=True)
        if check.returncode:
            repo=Path(tmp)/'repo'
            subprocess.run(['git','init','-q',str(repo)],check=True)
            subprocess.run(['git','-C',str(repo),'fetch','-q','--depth=1',URL,REF],check=True)
        def blob(path):
            return subprocess.check_output(['git','-C',str(repo),'show',REV+':'+path])
        native='benches/scale/diet6-rebase/run/fibonacci-scale.20/'
        fixture='work/proof-size/anatomy/artifacts/fresh-e12/'
        results=[]
        for prefix,total,digest in (
            (native,956804,'e8bdb05c917c1c1ecd7d95ff4f176ad9c8ac104098da516302766aff6d5aa96a'),
            (fixture,661912,'46f3754b18f3b10f7406ae9fee3789bbfbc65f25c26df134b68cd8edabc93d53')):
            proof,vk=blob(prefix+'proof.bin'),blob(prefix+'vk.bin')
            pub=json.loads(blob(prefix+'public.json'))
            if hashlib.sha256(proof).hexdigest()!=digest:
                raise RuntimeError('proof digest mismatch')
            ledger=ns['parse'](proof,vk,len(bytes.fromhex(pub['output'])))
            if ledger['serialized_bytes']!=total or ledger['categorized_bytes']!=total:
                raise RuntimeError('byte accounting mismatch')
            results.append(ledger)
        if results[0]['sections'][-1]['bytes']!=595112:
            raise RuntimeError('Mosaic size mismatch')
        sc=ns['scenarios'](proof,vk,len(bytes.fromhex(pub['output'])))
        if sc['result']!='ANATOMY_SCENARIOS_PASS' or sc['rejected']!=1690:
            raise RuntimeError('scenario coverage mismatch')
        print('ANATOMY_RECHECK_PASS inherited=956804 mosaic=595112 calibration=661912 malformed=1690')


if __name__=='__main__':
    main()
