#!/usr/bin/env python3
"""Hash-check frozen output; independently recompute verdicts without executing it."""
from pathlib import Path
import hashlib
import importlib.util
import json
import tarfile
import tempfile

OUT=Path(__file__).resolve().parent
manifest=json.loads((OUT/'native-output-capsule-manifest.json').read_text())
archive=OUT/'native-output-capsule.tar.xz'
if hashlib.sha256(archive.read_bytes()).hexdigest()!=manifest['archive_sha256']:
    raise ValueError('frozen archive hash differs')
def load(name):
    spec=importlib.util.spec_from_file_location(name,OUT/(name+'.py'))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
with tempfile.TemporaryDirectory(dir=OUT,prefix='frozen-recheck-') as directory:
    root=Path(directory)
    with tarfile.open(archive,'r:xz') as tar:
        members={m.name:m for m in tar.getmembers()}
        if set(members)!={f['path'] for f in manifest['files']}:
            raise ValueError('frozen inventory differs')
        for entry in manifest['files']:
            relative=Path(entry['path'])
            if relative.is_absolute() or '..' in relative.parts:raise ValueError('unsafe artifact path')
            member=members[entry['path']]
            if not member.isfile():raise ValueError('non-file artifact')
            data=tar.extractfile(member).read()
            if len(data)!=entry['bytes'] or hashlib.sha256(data).hexdigest()!=entry['sha256']:
                raise ValueError('artifact bytes differ: '+str(relative))
            path=root/relative;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)
    checked=root/'artifacts/prover-rate/virtual-a/checked'
    result={'consumer':load('score_probe').assess((checked/'consumer.stdout').read_text()),
            'traces':{name:load('score_trace').assess((checked/('trace-'+name+'.stdout')).read_text())
                      for name in ['fibonacci','hot-cell-increment','stream-copy']},
            'native_c3':load('score_c3').assess(checked/'native-c3')}
    if 'PASS=14 FAIL=0 SKIP=0' not in (checked/'selfcheck.stdout').read_text():raise ValueError('selfcheck incomplete')
    result['selfcheck']={'pass':14,'fail':0,'skip':0}
    if (checked/'vs-fibonacci.stdout').exists():
        result['actual_vs_instances']={name:load('score_vs').assess((checked/('vs-'+name+'.stdout')).read_text())
            for name in ['fibonacci','hot-cell-increment','shiftimm-64']}
    result['virtual_discharge']='UNKNOWN'
    print(json.dumps(result,sort_keys=True))
