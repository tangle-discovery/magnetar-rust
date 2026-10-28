```python
#!/usr/bin/env python3
import json,os,pathlib,subprocess,shutil,time,resource
from qemu_compare import ROOT,seeds,sha

def main():
    exe=ROOT/'references/rv64/upstream/jolt-current/target/release/examples/magnetar_reference';pinned=ROOT/'references/rv64/work'/('jolt-host-'+sha(exe))
    if not pinned.exists():shutil.copy2(exe,pinned)
    elf=ROOT/'references/rv64/work/envelopes/abi-probe-io.elf';folder=ROOT/'references/rv64/evidence/jolt-abi';folder.mkdir(exist_ok=True)
    env=os.environ.copy();env.update(RAYON_NUM_THREADS='4',JOLT_TRACER_CAPACITY_ROWS='65536')
    abi=json.loads((ROOT/'references/rv64/evidence/abi-boundaries.json').read_text())
    report={'host_sha256':sha(pinned),'envelope_sha256':sha(elf),'rows':[]}
    for i,seed in enumerate(seeds()):
        prefix=folder/f'io-{i}';argv=[str(pinned),str(elf),seed.hex(),str(prefix),'prove'];start=time.monotonic()
        with prefix.with_suffix('.log').open('w') as log:r=subprocess.run(argv,cwd=ROOT,env=env,stdout=log,stderr=log,timeout=120)
        assert r.returncode==0,prefix.with_suffix('.log').read_text()
        rec=json.loads(pathlib.Path(str(prefix)+'.receipt.json').read_text())
        expected=abi['rows'][i]['abi_expected_hex'][:-32]
        assert rec['output_hex'].startswith(expected) and set(rec['output_hex'][len(expected):])<=set('0')
        assert len(rec['output_hex'])==((len(expected)//2+7)//8*8)*2
        assert rec['proved'] and rec['verified'] and rec['wrong_input_rejected'] and rec['wrong_output_rejected']
        report['rows'].append({'seed_hex':seed.hex(),'argv':argv,'environment':{'RAYON_NUM_THREADS':'4','JOLT_TRACER_CAPACITY_ROWS':'65536'},'wall_seconds':time.monotonic()-start,'receipt':str(pathlib.Path(str(prefix)+'.receipt.json').relative_to(ROOT)),'output_hex':expected,'jolt_padded_output_hex':rec['output_hex'],'agree':True,'proved':rec['proved'],'verified':rec['verified'],'proof_path':str(pathlib.Path(str(prefix)+'.proof.bin').relative_to(ROOT)),'proof_sha256':sha(str(prefix)+'.proof.bin')})
        (ROOT/'references/rv64/evidence/jolt-abi-boundaries.json').write_text(json.dumps(report,indent=2)+'\n')
        print(f'JOLT_ABI seed={i} proved_verified=True',flush=True)
    print('JOLT_ABI_BOUNDARIES 8/8')
if __name__=='__main__':main()
```
