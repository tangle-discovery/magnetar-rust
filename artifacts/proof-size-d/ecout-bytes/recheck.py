#!/usr/bin/env python3
"""Run from the workspace/Knowledge-store root with the frozen repo available."""
import base64
import gzip
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

root=Path.cwd()
repo=root/'repo'
prefix=Path('pages/magnetar-rust-sandbox')
paths=['benches/ecout-byte-ledger.py','benches/tape-publicio-bytes.py',
       'artifacts/proof-size-d/ecout-bytes/native-ledger.rs',
       'artifacts/proof-size-d/ecout-bytes/source/ecout_constraints.rs',
       'artifacts/proof-size-d/ecout-bytes/source/ecout_third_read.rs']
for name in paths:
    page=root/prefix/(name+'.md')
    text=page.read_text()
    assert text.count('```')==2, 'exactly one fenced source block required'
    expected=text.split('\n',1)[1].rsplit('```',1)[0].encode()
    assert (repo/name).read_bytes()==expected, 'repo differs from published source: '+name
art=repo/'artifacts/proof-size-d/ecout-bytes'
spec=importlib.util.spec_from_file_location('ecout_byte_ledger',repo/'benches/ecout-byte-ledger.py')
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
source=art/'source/ecout_constraints.rs';original=source.read_bytes()
try:
    source.write_bytes(original.replace(b'4..64',b'4..63'))
    try: module.source_binding(module.load_tape())
    except ValueError: pass
    else: raise AssertionError('source mutation accepted')
finally:
    source.write_bytes(original)
out=art/'.build/knowledge-recheck.json'
p=subprocess.run([sys.executable,str(repo/'benches/ecout-byte-ledger.py'),'--out',str(out)],
                 cwd=repo,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
assert p.returncode==0,p.stdout
data=json.loads(out.read_text())
assert len(data['required_open_claim_ids'])==14
assert 'correctness-stream-copy' in data['required_open_claim_ids']
assert data['established_security_bits']==0 and not data['full_proof_gain_certified']
assert data['modeled_fullproof']['fullproof_exact_total']=='UNKNOWN'
page=root/prefix/'artifacts/proof-size-d/ecout-bytes/report.json.gz.b64.md'
encoded=page.read_text().split('\n',1)[1].rsplit('```',1)[0]
frozen=json.loads(gzip.decompress(base64.b64decode(encoded)))
for key in ['codec','R1CS','leaves','VS_bytes','native_parameter_shapes','diagnostic_binary_sha256']:
    assert frozen['standalone_source_exact'][key]==data['standalone_source_exact'][key],key
assert frozen['measured_actualfullproof']==data['measured_actualfullproof']
print(p.stdout.strip())
print('ECOUT_KNOWLEDGE_RECHECK_PASS source_mutation_rejected historical_full_bytes_conserved required_open=14')
