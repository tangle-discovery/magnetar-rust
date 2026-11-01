#!/usr/bin/env python3
"""Fresh/basis/boundary output checks plus the input-independent trace count."""
import hashlib,json,pathlib,secrets,struct,subprocess,sys
R=pathlib.Path(__file__).resolve().parents[3];D=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(R/'artifacts/reference-rv64i'));sys.path.insert(0,str(R/'artifacts/reference-rv64i/frozen'))
from models import m_keccak
from qemu_abi import elf
image=D/'candidate.elf';_,entry,segs=elf(image);assert all(f&1 for _,f,_,_ in segs), 'initialized data segment'
code=b''.join(data for _,f,data,_ in segs);assert len(code)%4==0
words=struct.unpack('<'+'I'*(len(code)//4),code)
assert len(words)==4781
assert all(w&127 not in [0x63,0x6f,0x67] for w in words), 'data-dependent or indirect control flow'
assert sum(w==0x73 for w in words)==30 and words[-1]==0x73
seeds=[{'label':'basis-'+str(i),'seed':(1<<i).to_bytes(32,'little').hex()} for i in range(256)]
seeds += [{'label':'fresh-extra-'+str(i),'seed':secrets.token_hex(32)} for i in range(64)]
for i in range(4):
 for v in [1,(1<<63),(1<<64)-1]:
  s=[0]*4;s[i]=v;seeds.append({'label':f'word-{i}-{v:x}','seed':b''.join(x.to_bytes(8,'little') for x in s).hex()})
rows=[]
for item in seeds:
 seed=item['seed'];cmd=[str(R/'target/keccak-native-d'),str(image),seed,'8192'];p=subprocess.run(cmd,capture_output=True,text=True,check=True)
 got=json.loads(p.stdout);want=m_keccak(bytes.fromhex(seed)).hex()
 assert got['halted'] and got['retired']==4781 and got['output']==want and len(want)==400
 rows.append(dict(item,command=cmd,observed=got,expected=want))
(D/'extra-seeds.json').write_text(json.dumps({'elf_sha256':hashlib.sha256(image.read_bytes()).hexdigest(),'seed_cases':len(rows),'static_text_instructions':len(words),'ecalls':30,'control_flow':'No conditional/indirect/jump instructions; every text instruction lies on the single successful path. Native interpreter decodes all words. Count is input-independent under this ABI.','scope':'Finite output equivalence tests; not a universal circuit lower bound.','rows':rows},indent=2)+'\n')
print(f'KECCAK_EXTRA_PASS seeds={len(rows)} retired=4781 instructions={len(words)} ecalls=30 no_initialized_data=True')
