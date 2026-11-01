"""Derive existing tape Base leaf occurrences from the literal source function.
Also emit the proposed consumer's factor-position schedules, marked DESIGN.
No existing protocol implementation or degrees are changed.
"""
import hashlib,json,re,subprocess
from pathlib import Path
BASE=Path(__file__).resolve().parent;ROOT=BASE.parents[2]
source=(ROOT/'crates/mprove/src/memstages.rs').read_text()
start=source.index('fn tape_sc_kinds(');end=source.index('\n}\n',start)+2
fn=source[start:end]
constants='\n'.join(s for s in source.splitlines() if s.startswith('pub const AUX_') and ': u32 =' in s)
prefix='''#[derive(Clone)] enum FacKind { Public, Base(u32,Vec<usize>) }
struct TapeStage { lt: usize, lq: usize }
fn pref(n: usize)->Vec<usize>{(0..n).collect()}
'''
layout=(ROOT/'crates/marith/src/layout.rs').read_text()
order=layout[layout.index('pub const ORDER: [SegId;'):].split('];',1)[0]
tape_code=re.findall(r'SegId::(\w+)',order).index('Tape')
assert tape_code==15
main='''fn main(){let st=TapeStage{lt:20,lq:3};
for (i,products) in tape_sc_kinds(&st,7,TAPE_CODE).iter().enumerate(){
 for (p,fs) in products.iter().enumerate(){for (f,k) in fs.iter().enumerate(){
 match k{FacKind::Public=>println!("{} {} {} public",i,p,f),
 FacKind::Base(code,pos)=>println!("{} {} {} base {} {:?}",i,p,f,code,pos)}
}}}}
'''.replace('TAPE_CODE',str(tape_code))
native=BASE/'native';native.mkdir(exist_ok=True)
(native/'derive-current.rs').write_text(prefix+constants+'\n'+fn+'\n'+main)
(BASE/'current-kinds.rs').write_text(prefix+constants+'\n'+fn+'\n'+main)
rustc='/opt/cache/cargo/bin/rustc'
argv=[rustc,'--edition=2021',str(native/'derive-current.rs'),'-o',str(native/'derive-current')]
subprocess.run(argv,check=True,capture_output=True,text=True)
r=subprocess.run([str(native/'derive-current')],check=True,capture_output=True,text=True)
stages=[dict(name=n,public_finals=0,base_occurrences=[]) for n in ['S1v','S1c','S1t','S2n','S3n','S4b','S4c','S6','S7']]
for s in r.stdout.splitlines():
 parts=s.split(' ',5);sc,prod,factor=map(int,parts[:3]);d=stages[sc]
 if parts[3]=='public':d['public_finals']+=1
 else:d['base_occurrences'].append(dict(product=prod,factor=factor,component=int(parts[4]),positions=json.loads(parts[5])))
direct=[dict(name='D1',component=106,dimension='a+3',value='public output MLE'),dict(name='D2',component=101,dimension='n+5',value='0; cycle point=0'),dict(name='D3',component=102,dimension='n+5',value='public output length bit-MLE; cycle point=all1'),dict(name='D4.PB8',component=105,dimension='n+6',value='d4'),dict(name='D4.Tape',component=tape_code,dimension='n+7',value='same d4, point=[b,j,0,t]')]
geometry={'101.OFF':'n+5','102.OFFS':'n+5','110.LF5':'n+5','111.CL':'n+5','105.PB8':'n+6','106.Q8':'a+3','108.LH':'n+4','112.CJ':'n+8','113.OFFW':'n+6','114.OFFSW':'n+6','120+k.EQM[k]':'n+4 per k<a',str(tape_code)+'.Tape':'n+7'}
result=dict(kind='evidence',source_sha256=hashlib.sha256(source.encode()).hexdigest(),function_sha256=hashlib.sha256(fn.encode()).hexdigest(),n=20,a=3,tape_alloc=7,stages=stages,direct_checks=direct,geometry=geometry,base_occurrences=sum(len(x['base_occurrences']) for x in stages),direct_occurrences=5,public_finals=sum(x['public_finals'] for x in stages),discharge='All Base occurrences and D1-D4 append to common-G Mosaic claims; public finals independently evaluated by sc_verify. Separate scan has its own claims. No Derived assumption introduced.')
(BASE/'current-leaves.json').write_text(json.dumps(result,indent=2)+'\n')
design=[]
for n in [12,16,20,22]:
 for a in [0,3,5,8,20]:
  # Coordinate order is [b(3),q(a),j(3),t(n)], all LSB-first.
  b=list(range(3));q=list(range(3,3+a));j=list(range(3+a,6+a));t=list(range(6+a,6+a+n))
  factors=[dict(name='eq_bit',positions=b,discharge='public'),dict(name='eq_lane',positions=j,discharge='public'),dict(name='eq_cycle',positions=t,discharge='public'),dict(name='mask',positions=t+j,discharge='common-G mask leaf'),dict(name='public_byte_table',positions=q+b,discharge='public MLE')]
  factors += [dict(name=f'match[{k}]',positions=t+j+[q[k]],discharge=f'affine final = 1+rho_q[{k}]+A[{k}](rho_t,rho_j), A to common-G') for k in range(a)]
  degrees=[sum(i in f['positions'] for f in factors) for i in range(n+a+6)]
  assert degrees==[2]*3+[2]*a+[a+2]*(n+3)
  design.append(dict(status='DESIGN',n=n,a=a,order='b[3],q[a],j[3],t[n]',factors=factors,round_degrees=degrees,sum_degrees=sum(degrees),sumcheck_statistical_error_numerator=sum(degrees),field_denominator='2^256, conditional full-field independent public coins',remaining_nonpublic_leaves=a+1,public_table_bits=8*(1<<a),mask_bits=8*(1<<n),address_bits=8*a*(1<<n),counter_before_after_padded_bits=64*(1<<n)))
(BASE/'design-schedules.json').write_text(json.dumps(design,separators=(',',':'))+'\n')
print(f'GEOMETRY PASS current_base_occurrences={result["base_occurrences"]} direct_occurrences=5 public_finals={result["public_finals"]}; DESIGN_schedules={len(design)}')
if __name__=='__main__':pass
