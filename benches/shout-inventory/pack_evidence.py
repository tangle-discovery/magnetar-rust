#!/usr/bin/env python3
"""Preserve the complete native proof and source-bound gates as bounded pages."""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import zlib


def sha(raw): return hashlib.sha256(raw).hexdigest()
def main():
    root = Path('benches/shout-inventory')
    prefix = Path('pages/magnetar-rust-sandbox/work/proof-size/artifacts/shout-inventory')
    mirror = root/'knowledge-mirror'; directory = mirror/prefix; directory.mkdir(parents=True,exist_ok=True)
    files = {}
    for name in ['proof.bin','vk.bin','public.json','input.bin']:
        files['after/'+name] = base64.b64encode((root/'native/after'/name).read_bytes()).decode()
    files['program.elf'] = base64.b64encode(Path('guests/fibonacci.elf').read_bytes()).decode()
    for name in ['inventory-release-tests.log','inventory-release-build.log','inventory-selfcheck.log','inventory-native-controls.log']:
        files['logs/'+name] = base64.b64encode((Path('..')/name).read_bytes()).decode()
    payload = dict(certificate=json.loads((root/'native/certificate.json').read_text()),files=files,
        source=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
        crates_tree=subprocess.check_output(['git','rev-parse','HEAD:crates'],text=True).strip(),
        source_files={str(p):sha(p.read_bytes()) for p in [Path('crates/mprove/src')/name for name in
            ['shout_stage.rs','shout_inventory.rs','shout_index_bridge.rs','shout_inventory_tests.rs']]})
    raw = json.dumps(payload,sort_keys=True,separators=(',',':')).encode(); compressed = zlib.compress(raw,9)
    manifest = dict(compressed_sha256=sha(compressed),payload_sha256=sha(raw),chunks=[])
    for i,start in enumerate(range(0,len(compressed),49152)):
        chunk = compressed[start:start+49152]; name = f'native.{i:03d}.b64.md'
        (directory/name).write_text('```base64\n'+base64.b64encode(chunk).decode()+'\n```\n')
        manifest['chunks'].append(dict(path=str(prefix/name),sha256=sha(chunk),bytes=len(chunk)))
    (directory/'manifest.json.md').write_text('```json\n'+json.dumps(manifest,indent=2)+'\n```\n')
    (directory/'recheck.py.md').write_text('```python\n'+(root/'recheck_archive.py').read_text()+'```\n')
    print('SHOUT_EVIDENCE_PACKED',len(compressed),'bytes',len(manifest['chunks']),'bounded_chunks')


if __name__ == '__main__': main()
