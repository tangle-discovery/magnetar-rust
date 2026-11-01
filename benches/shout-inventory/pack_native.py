#!/usr/bin/env python3
"""Pack complete new native files, all controls and exact source identities."""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import zlib


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    repo=Path(__file__).resolve().parents[2]
    workspace=repo.parent
    cases=['native-reviewed-small','native-reviewed-e16','native-baseline-small',
        'native-baseline-e16','native-mem4-small','native-mem4-e16','native-mem4-ecall-rd0']
    files={}
    wanted=['proof.bin','vk.bin','public.json','input.bin','program.elf','receipt.json','executed.patch']
    for name in cases:
        directory=workspace/name
        for p in sorted(directory.rglob('*')):
            if p.is_file() and (p.name in wanted or p.suffix in ['.stderr','.stdout']
                or p.name=='certificate.json'):
                files[name+'/'+str(p.relative_to(directory))]=p.read_bytes()
    for name in ['reviewed-build.log','reviewed-anatomy-build.log','mem4-first-error.log',
        'mem4-first-error.patch','mem4-build.log','mem4-anatomy-build.log','delivery-build.log',
        'current-shout-tests.log','mem4-shout-tests.log','delivery-selfcheck.log','mem4-selfcheck.log',
        'reviewed-final-replay.log','mem4-final-replay.log']:
        files['logs/'+name]=(workspace/name).read_bytes()
    # Baseline frozen codec bytes remain their own source/workload cell.
    files['retained-baseline/proof.bin']=(workspace/'native-retained-baseline/after/proof.bin').read_bytes()
    files['retained-baseline/certificate.json']=(workspace/'native-retained-baseline/certificate.json').read_bytes()
    files['native-summary.json']=(repo/'target/native-summary.json').read_bytes()
    files['native-cross-mode.json']=(repo/'target/native-cross-mode.json').read_bytes()
    identity={}
    for name,path in [('delivery',repo),('reviewed',workspace/'shout-reviewed'),('mem4',workspace/'shout-current')]:
        source=subprocess.check_output(['git','rev-parse','HEAD'],cwd=path,text=True).strip()
        paths=subprocess.check_output(['git','ls-files','crates','Cargo.toml','Cargo.lock','.cargo','guests'],cwd=path,text=True).splitlines()
        source_hashes={n:sha((path/n).read_bytes()) for n in paths if (path/n).is_file()}
        data=dict(source=source,files=source_hashes,
            files_sha256=sha(json.dumps(source_hashes,sort_keys=True).encode()),
            diff_sha256=sha(subprocess.check_output(['git','diff','--binary'],cwd=path)))
        identity[name]=data
    primary=['crates/mprove/src/'+n for n in ['c3.rs','memwire256.rs','memory_construction.rs',
        'ecall_a1.rs','wire.rs','protocol3.rs','preprocess.rs']]
    subprocess.run(['git','diff','--exit-code','b6979b5','--']+primary+
        ['crates/marith','crates/mpcs','crates/mfield','crates/mhash'],cwd=repo,check=True)
    identity.update(primary_unchanged=True, sandbox='sandbox-ac94f23d918a',
        branch=subprocess.check_output(['git','branch','--show-current'],cwd=repo,text=True).strip(),
        primary_sha256={n:sha((repo/n).read_bytes()) for n in primary},
        reviewed_patch_sha256=sha((repo/'benches/shout-inventory/owner-seam.patch').read_bytes()),
        mem4_patch_sha256=sha((repo/'benches/shout-inventory/owner-mem4.patch').read_bytes()),
        compiler=subprocess.check_output(['/opt/cache/cargo/bin/rustc','-Vv'],text=True))
    for p in (repo/'benches/shout-inventory').glob('*'):
        if p.is_file():
            files['instruments/'+p.name]=p.read_bytes()
    for p in Path('/home/agent/inputs').rglob('*'):
        if p.is_file():
            identity.setdefault('mounts',{})[str(p)]=sha(p.read_bytes())
    identity['command_runtime_sha256']={name:sha(json.dumps(json.loads(files[name+'/receipt.json'])['commands'],sort_keys=True).encode()) for name in cases}
    payload=dict(native_cases=cases, source_identity=identity,
        files_manifest={n:dict(bytes=len(raw),sha256=sha(raw)) for n,raw in files.items()},
        files={n:base64.b64encode(raw).decode() for n,raw in files.items()})
    raw=json.dumps(payload,sort_keys=True,separators=(',',':')).encode()
    compressed=zlib.compress(raw,9)
    prefix=Path('pages/magnetar-rust-sandbox/work/proof-size/artifacts/shout-native')
    mirror=repo/'target/shout-knowledge-mirror'; out=mirror/prefix; out.mkdir(parents=True,exist_ok=True)
    manifest=dict(compressed_sha256=sha(compressed),payload_sha256=sha(raw),chunks=[])
    for i,start in enumerate(range(0,len(compressed),49152)):
        chunk=compressed[start:start+49152]; name=f'native.{i:03d}.b64.md'
        (out/name).write_text('```base64\n'+base64.b64encode(chunk).decode()+'\n```\n')
        manifest['chunks'].append(dict(path=str(prefix/name),bytes=len(chunk),sha256=sha(chunk)))
    (out/'manifest.json.md').write_text('```json\n'+json.dumps(manifest,indent=2)+'\n```\n')
    (out/'source-identity.json.md').write_text('```json\n'+json.dumps(identity,indent=2)+'\n```\n')
    (out/'recheck.py.md').write_text('```python\n'+(repo/'benches/shout-inventory/check_native_archive.py').read_text()+'```\n')
    (mirror/'shout_native_recheck.py').write_bytes((repo/'benches/shout-inventory/check_native_archive.py').read_bytes())
    print('SHOUT_NATIVE_EVIDENCE_PACKED',len(cases),'native proofs',len(files),'files',len(manifest['chunks']),'chunks',len(compressed),'compressed bytes')


if __name__=='__main__':
    main()
