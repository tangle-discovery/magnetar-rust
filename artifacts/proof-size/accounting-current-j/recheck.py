#!/usr/bin/env python3
"""Replay retained bytes and validate freshly built native decoders without proving."""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import account as a
from import_lead import protocol_digest
from table_controls import validate


def main():
    expected='10f3a6930e5a026cbd6ce21c1bbabc46475c0dabac6f1537ddf2915a47c3e1a7'
    assert protocol_digest(a.ROOT)==expected
    decoder=Path(os.environ.get("ACCOUNTING_DECODER",str(a.BASE/"decode")))
    results=[]
    for mode in ['current-small','lead-current-e20']:
        folder=a.BASE/mode
        receipt=json.loads((folder/'receipt.json').read_text())
        stored=json.loads((folder/'account.json').read_text())
        for path,digest in receipt['files'].items():
            assert a.digest(a.ARTIFACT_ROOT/path)==digest, path
        proc=subprocess.run([str(decoder),str(folder/'proof.bin'),str(folder/'vk.bin'),str(folder/'public.json')],capture_output=True,text=True)
        assert proc.returncode==0,proc.stderr
        geometry={}
        for line in proc.stdout.splitlines():
            if line.startswith('ACCEPT_ROUNDTRIP '): geometry.update({k:int(v) for k,v in re.findall(r'(\w+)=(\d+)',line)})
            elif line.startswith(('G {','ROM {','RAM0 {')):
                key,val=line.split(' ',1); geometry[key]=json.loads(val)
        raw=(folder/'proof.bin').read_bytes()
        current=a.parse(raw,geometry)
        assert current['geometry']==stored['geometry']
        validate(raw,stored,geometry)
        for name in ['account-controls','proof-controls','table-controls','format-controls']:
            report=json.loads((folder/(name+'.json')).read_text())
            assert report['count']>0 and report['verdict'].endswith('PASS')
        results.append({'mode':mode,'proof_bytes':len(raw),'proof_sha256':hashlib.sha256(raw).hexdigest(),
                        'native_roundtrip':'PASS','raw_partition':'PASS'})
        print('CURRENT_ARTIFACT_RECHECK_PASS',mode,len(raw))
    report={'protocol_files_sha256':expected,'decoder_binary':a.digest(decoder),
            'verifier_binary':a.digest(a.ROOT/'target/release/magnetar-verify'),'proofs':results,
            'classification':'reverification only; no new prove; original producer binaries remain bound in original receipts'}
    (a.BASE/'recheck.json').write_text(json.dumps(report,indent=2)+'\n')


if __name__=='__main__':main()
