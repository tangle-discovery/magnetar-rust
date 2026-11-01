#!/usr/bin/env python3
"""Build only the recovery Keccak arms; preserve native argv and ELF hashes."""
from pathlib import Path
import subprocess, os, json, hashlib, datetime
ROOT=Path(__file__).resolve().parents[4]
HERE=Path(__file__).resolve().parent
ENV=dict(os.environ, PATH='/opt/cache/cargo/bin:'+os.environ['PATH'])
ENV.pop('RUSTC_WRAPPER',None)
rows=[]
def call(argv):
    p=subprocess.run([str(x) for x in argv],cwd=ROOT,env=ENV,capture_output=True,text=True)
    rows.append(dict(argv=[str(x) for x in argv],cwd=str(ROOT),returncode=p.returncode,stdout=p.stdout,stderr=p.stderr))
    assert p.returncode==0,rows[-1]
call(['rustc','--version','--verbose'])
for arm in ['incumbent','complement','mapped-complement','based-mapped-complement']:
    d=HERE/arm
    call(['rustc','--edition','2021','-C','opt-level=3','-C','target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,-zbb','-C','panic=abort','-C','code-model=small','--target','riscv64imac-unknown-none-elf','-C','link-arg=-Tguests/link.ld','-C','link-arg=--build-id=none',d/'main.rs','-o',d/'raw.elf'])
    out=d/('rebuilt.elf' if arm=='incumbent' else 'keccak-f1600.elf')
    call([ROOT/'target/release/normalize',d/'raw.elf',out])
    if arm=='incumbent':assert out.read_bytes()==(d/'keccak-f1600.elf').read_bytes(),'incumbent build not exact'
call(['rustc','--edition','2021','-O','-C','panic=abort',HERE/'native-run.rs','--extern','mvm=target/release/libmvm.rlib','-L','dependency=target/release/deps','-o',ROOT/'target/recovery-a-keccak-native'])
call(['rustc','--edition','2021','-O','-C','panic=abort',HERE/'native-normalize-run.rs','--extern','normalize=target/release/libnormalize.rlib','-L','dependency=target/release/deps','-o',ROOT/'target/recovery-a-keccak-normalize-native'])
hashes={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for arm in ['incumbent','complement','mapped-complement','based-mapped-complement'] for p in (HERE/arm).glob('*') if p.is_file()}
hashes['target/recovery-a-keccak-native']=hashlib.sha256((ROOT/'target/recovery-a-keccak-native').read_bytes()).hexdigest()
(HERE/'build-receipt.json').write_text(json.dumps(dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),rows=rows,hashes=hashes),indent=2)+'\n')
print('KECCAK_BUILD_PASS incumbent_rebuilt_exact=True')
