#!/usr/bin/env python3
"""Independent root rerun: official QEMU RV64I + unchanged mandatory model.
Provision the repository-pinned QEMU engine first if it is absent. This exports
fresh transcripts and never modifies canonical frozen fixtures/checkers.
"""
from pathlib import Path
import subprocess,json,datetime,platform,hashlib,sys,secrets
ROOT=Path(__file__).resolve().parents[4];HERE=Path(__file__).resolve().parent
REF=ROOT/'artifacts/reference-rv64i'
sys.path[:0]=[str(REF/'frozen'),str(REF)]
from qemu_abi import execute,engine_path,engine_env
from models import m_keccak
stage=sys.argv[1];D=HERE/stage;D.mkdir(exist_ok=False)
elf=ROOT/'guests/keccak-f1600.elf'
seeds={'zero':bytes(32).hex(),'ff':(b'\xff'*32).hex(),'seq':bytes(range(32)).hex()}
for i in range(5):seeds['new-reference-'+str(i)]=secrets.token_bytes(32).hex()
rows=[]
for label,h in seeds.items():
 seed=bytes.fromhex(h);result=execute(elf,seed,D/(label+'.jsonl'))
 observed=result[0].hex()
 result={'output_hex':observed,'ecalls':result[1]}
 expected=m_keccak(seed).hex();assert observed==expected,(label,result,expected)
 rows.append(dict(label=label,seed_hex=h,result=result,expected_output=expected))
hashes={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [elf,ROOT/'guests/src/keccak-f1600/main.rs',Path(__file__),REF/'qemu_abi.py',REF/'frozen/models.py',engine_path()]}
(D/'receipt.json').write_text(json.dumps(dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),host=platform.node(),platform=platform.platform(),argv=sys.argv,qemu_version=subprocess.check_output([str(engine_path()),'--version'],env=engine_env(),text=True),hashes=hashes,rows=rows,scope='independent official QEMU mandatory outputs; native exact instruction counts tested separately'),indent=2)+'\n')
print('RECOVERY_KECCAK_OFFICIAL_QEMU_PASS',len(rows),'full200byte_outputs')
