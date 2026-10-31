"""Apply compiler-identified packed constant embeddings in owned legacy drivers."""
import json,re,sys
from pathlib import Path
owned={'crates/mprove/src/'+x for x in ('memwire.rs','memwire_stages.rs','memstages_stages.rs')}
edits={}
for line in open(sys.argv[1]):
 try: d=json.loads(line)
 except ValueError: continue
 if d.get('reason')!='compiler-message': continue
 d=d['message']
 for sp in d['spans']:
  if sp['file_name'] not in owned: continue
  if not re.search(r'expected `F256`, found (?:integer|`(?:u128|\{integer\}|u64|u8)`)',sp.get('label') or ''): continue
  p=Path(sp['file_name']); data=p.read_bytes(); old=data[sp['byte_start']:sp['byte_end']].decode()
  if not (re.fullmatch(r'[0-9][0-9a-fx_u]*',old) or re.search(r'\bas u(?:128|64|8)$',old) or '1u128 <<' in old or old.startswith('1u128 |')): continue
  new='ZERO' if old in ('0','0u128') else 'ONE' if old in ('1','1u128') else 'from_u128('+old+')'
  edits.setdefault(p,{})[(sp['byte_start'],sp['byte_end'])]=new
for p,es in edits.items():
 data=p.read_bytes(); last=len(data)+1;n=0
 for (a,b),new in sorted(es.items(),reverse=True):
  if b>last: continue
  data=data[:a]+new.encode()+data[b:];last=a;n+=1
 p.write_bytes(data);print(p,n)
