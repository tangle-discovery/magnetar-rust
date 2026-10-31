#!/usr/bin/env python3
"""Fresh deterministic baseline, independent wire accounting and CLI adversarial probes.
Run from repo root: python3 scripts/proof-size/protocol/audit.py
No shared source edits. Native .bin files stay local; deterministic inputs/hash manifest is published.
"""
import ast,csv,hashlib,json,os,pathlib,platform,random,struct,subprocess,time
P=pathlib.Path(__file__).resolve().parent
ROOT=P.parents[2]
A=P/'artifacts'; L=P/'logs'
A.mkdir(exist_ok=True); L.mkdir(exist_ok=True)
ENV=dict(os.environ,RUSTC_WRAPPER='',PATH='/opt/cache/cargo/bin:'+os.environ['PATH'],RAYON_NUM_THREADS='2',MAGNETAR_THREADS='2')
def run(args,**kw):
    return subprocess.run(list(map(str,args)),cwd=ROOT,env=ENV,stdout=subprocess.PIPE,stderr=subprocess.PIPE,**kw)
def sha(p): return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def checked(args,label):
    r=run(args); (L/(label+'.log')).write_bytes(r.stdout+r.stderr)
    if r.returncode: raise RuntimeError((label,r.returncode,r.stderr[-1500:]))
    return r.stdout.decode()
seed=A/'seed.bin'; seed.write_bytes(bytes(range(32)))
program=ROOT/'guests/fibonacci.elf'; other=ROOT/'guests/hot-cell-increment.elf'
bins={n:ROOT/'target/release'/('magnetar-'+n) for n in ['prove','verify','preprocess']}
checked([bins['preprocess'],'--program',program,'--vk',A/'vk.bin'],'preprocess')
checked([bins['preprocess'],'--program',other,'--vk',A/'vk2.bin'],'preprocess2')
checked([bins['prove'],'--program',program,'--input',seed,'--cycles','4096','--proof',A/'proof.bin','--public',A/'public.json'],'prove')
rlibs={n:next((ROOT/'target/release/deps').glob('lib'+n+'-*.rlib')) for n in ['mprove','mvm','mpcs','marith','mhash']}
cmd=['/opt/cache/cargo/bin/rustc','--edition=2021','-C','opt-level=3','-C','panic=abort',P/'probe.rs','-L','dependency='+str(ROOT/'target/release/deps'),'-o',A/'protocol-probe']
for n,f in rlibs.items(): cmd+=['--extern',n+'='+str(f)]
checked(cmd,'compile-probe')
probe=checked([A/'protocol-probe',A/'proof.bin',A/'vk.bin',A/'public.json'],'probe')
data=(A/'proof.bin').read_bytes(); vk=(A/'vk.bin').read_bytes(); pub=json.loads((A/'public.json').read_text())
actual_t=1<<struct.unpack_from('<I',data,8)[0]; retired=struct.unpack_from('<I',data,12)[0]
geometry=[]
for line in probe.splitlines():
    if line.startswith('GEOMETRY'):
        d={k:ast.literal_eval(v) for k,v in (f.split('=',1) for f in line.split('\t')[1:])}; geometry.append(d)
atoms=[]; scs=[]; tops=[]; tags=[]
class Reader:
    def __init__(self,start,end,comp): self.p=start; self.end=end; self.comp=comp
    def atom(self,n,name,kind='essential'):
        start=self.p; self.p+=n
        assert self.p<=self.end,(self.comp,name,self.p,self.end)
        atoms.append(dict(component=self.comp,offset=start,length=n,name=name,kind=kind))
        return data[start:self.p]
    def u(self,name): return int.from_bytes(self.atom(4,name,'framing'),'little')
    def fields(self,n,name,kind='essential',width=32):
        for i in range(n): self.atom(width,f'{name}[{i}]',kind)
    def done(self): assert self.p==self.end,(self.comp,self.p,self.end)
def bound(r,name):
    start=r.p; nr=r.u(name+'.round_count'); degs=[]
    for j in range(nr):
        nc=r.u(f'{name}.round[{j}].coefficient_count'); degs.append(nc-1)
        r.fields(nc,f'{name}.round[{j}]','f128')
    nc=r.u(name+'.claims_count'); claims=[]
    for k in range(nc):
        off=r.p; i=r.u(f'{name}.claim[{k}].id'); r.fields(1,f'{name}.claim[{k}].value','f128'); claims.append((off,i))
    ne=r.u(name+'.rho_count'); r.fields(ne,name+'.rho','echo128')
    scs.append(dict(component=r.comp,name=name,start=start,end=r.p,rounds=nr,degrees=degs,sum_degrees=sum(degs),claims=claims))
def native(r,name):
    start=r.p; nr=r.u(name+'.round_count'); degs=[]
    for j in range(nr):
        nc=r.u(f'{name}.round[{j}].coefficient_count'); degs.append(nc-1)
        r.fields(nc,f'{name}.round[{j}]')
    nf=r.u(name+'.finals_count'); r.fields(nf,name+'.finals')
    scs.append(dict(component=r.comp,name=name,start=start,end=r.p,rounds=nr,degrees=degs,sum_degrees=sum(degs),finals=nf))
def twist(r):
    r.fields(6,'q','echo128'); n=r.u('r_j_count'); r.fields(n,'r_j','echo128')
    n=r.u('prior_count'); r.fields(n,'prior','f128')
    for i in range(r.u('i2_count')): bound(r,f'I2[{i}]')
    bound(r,'I3')
    for i in range(r.u('i1_count')): bound(r,f'I1[{i}]')
    r.fields(r.u('iota_count'),'ram0_iota','f128')
    for i in range(r.u('incw_count')): r.fields(r.u(f'incw[{i}].count'),f'incw[{i}]','f128')
    off=r.p; tag=r.u('fresh_tag'); tags.append((r.comp,off,tag))
    if tag==1:
        r.fields(6,'fresh_q','echo128'); r.fields(r.u('fresh_j_count'),'fresh_j','echo128')
        r.fields(1,'fresh_v','f128'); r.fields(64,'fresh_bits','f128')
    for i in range(r.u('onehot_sequences')):
        for j in range(r.u(f'onehot[{i}].count')):
            nr=r.u(f'onehot[{i}][{j}].r_count')
            r.fields(nr,f'onehot[{i}][{j}].r','echo128'); r.fields(nr,f'onehot[{i}][{j}].r_prime','echo128')
            r.fields(1,f'onehot[{i}][{j}].C','echo128'); bound(r,f'onehot[{i}][{j}]')
    for i in range(r.u('nonempty_sequences')):
        for j in range(r.u(f'nonempty[{i}].count')): bound(r,f'nonempty[{i}][{j}]')
    for i in range(r.u('bitbind_count')):
        r.fields(r.u(f'bitbind[{i}].gamma_count'),f'bitbind[{i}].gamma','echo128')
        r.fields(r.u(f'bitbind[{i}].bits_count'),f'bitbind[{i}].bits','f128'); bound(r,f'bitbind[{i}]')
def sc_list(r,comp):
    for i in range(r.u('sc_count')):
        n=r.u(f'sc[{i}].byte_length'); end=r.p+n; native(r,f'{comp}[{i}]'); assert r.p==end
def opening(r,ell,dims,root=False):
    if root: r.atom(32,'cm_G','root')
    r.fields(ell,'batch.r_G','echo256'); r.fields(1,'batch.v_G')
    nr=r.u('batch.round_count'); r.fields(nr*3,'batch.rounds')
    scs.append(dict(component=r.comp,name='batch',rounds=nr,degrees=[2]*nr,sum_degrees=2*nr))
    n=r.u('ringswitch.length'); end=r.p+n
    r.fields(256,'ringswitch.s'); rs_nr=(n-256*32-32)//96; r.fields(rs_nr*3,'ringswitch.rounds'); r.fields(1,'ringswitch.final'); assert r.p==end
    scs.append(dict(component=r.comp,name='ringswitch',rounds=rs_nr,degrees=[2]*rs_nr,sum_degrees=2*rs_nr))
    n=r.u('ligerito.length'); end=r.p+n
    r.atom(32*(len(dims)-1),'ligerito.roots','root')
    for i,(mu,nu) in enumerate(dims):
        q=min(149,1<<(mu+3)); cols=1<<(nu+(i>0))
        r.atom(16*q*cols,f'ligerito.level[{i}].rows','authenticated_rows')
    for i,(mu,nu) in enumerate(dims):
        q=min(149,1<<(mu+3)); r.atom(q*(mu+3)*32,f'ligerito.level[{i}].paths','merkle_paths')
    r.fields(dims[0][0]*3,'ligerito.rounds'); r.fields(1,'ligerito.w'); assert r.p==end
    scs.append(dict(component=r.comp,name='ligerito',rounds=dims[0][0],degrees=[2]*dims[0][0],sum_degrees=2*dims[0][0]))
pos=16; atoms.append(dict(component='header',offset=0,length=16,name='magic/version/log_T/retired',kind='statement'))
names=['VS','TwistRegs','TwistRam','TwistTape','TapeScan','TwistState','RouterShift','RouterStore','Shout','Mosaic']
for comp in names:
    r=Reader(pos,len(data),comp); n=r.u('section_length'); start=r.p; r.end=start+n
    tops.append(dict(component=comp,start=start,end=r.end,bytes=n))
    if comp=='VS':
        for i in range(2):
            nr=r.u(f'outer[{i}].round_count'); ds=[]
            for j in range(nr):
                m=r.u(f'outer[{i}][{j}].coefficient_count'); ds.append(m-1); r.fields(m,f'outer[{i}][{j}]')
            scs.append(dict(component=comp,name=f'outer[{i}]',rounds=nr,degrees=ds,sum_degrees=sum(ds)))
        r.fields(6,'outer.v'); nr=r.u('inner.round_count'); ds=[]
        for j in range(nr):
            m=r.u(f'inner[{j}].coefficient_count'); ds.append(m-1); r.fields(m,f'inner[{j}]')
        scs.append(dict(component=comp,name='inner',rounds=nr,degrees=ds,sum_degrees=sum(ds)))
        r.fields(1,'v_w'); r.fields(r.u('segment_count'),'v_seg')
    elif comp in ['TwistRegs','TwistRam','TapeScan']: twist(r)
    elif comp=='TwistTape': r.fields(1,'d4',width=16); sc_list(r,comp)
    elif comp=='Shout': sc_list(r,comp)
    elif comp=='TwistState':
        nr=r.u('round_count'); r.fields(2*nr,'rounds','f128'); r.fields(r.u('bits_count'),'bits','f128')
        scs.append(dict(component=comp,name='state',rounds=nr,degrees=[1]*nr,sum_degrees=nr))
    elif comp=='RouterShift': r.fields(1,'y','f128'); bound(r,'shift'); r.fields(1,'rs1v','f128'); r.fields(16,'hlo','f128'); r.fields(16,'hhi','f128')
    elif comp=='RouterStore': bound(r,'store'); r.fields(5,'lowbits','f128')
    else:
        r.comp='Mosaic.G'; opening(r,geometry[0]['l'],geometry[0]['dims'],True)
        rom_length=r.u('ROM.length'); rom_end=r.p+rom_length; r.comp='Mosaic.ROM'
        rom_log=max(13,struct.unpack_from('<I',vk,75)[0]+(struct.unpack_from('<I',vk,79)[0]-1).bit_length())
        # Small fixture ROM and RAM0 use single-level schedules, n<19, nu0=6.
        opening(r,rom_log,[(rom_log-7-6,6)]); assert r.p==rom_end
        r.comp='Mosaic.RAM0'; ramlog=struct.unpack_from('<I',vk,115)[0]+6
        opening(r,ramlog,[(ramlog-7-6,6)])
    r.done(); pos=r.p
assert pos==len(data); assert sum(x['length'] for x in atoms)==len(data)
with (A/'atoms.csv').open('w') as f:
    w=csv.DictWriter(f,fieldnames=atoms[0].keys()); w.writeheader(); w.writerows(atoms)
(A/'reductions.json').write_text(json.dumps(scs,indent=2)+'\n')
(A/'geometry.json').write_text(json.dumps(geometry,indent=2)+'\n')
rows=[]
def verify_case(name,b=None,public=None,key=None,expect=False):
    path=A/'mutation.bin'; path.write_bytes(data if b is None else b)
    pp=A/'mutation.json'; pp.write_text(json.dumps(pub if public is None else public))
    r=run([bins['verify'],'--vk',key or A/'vk.bin','--cycles','4096','--proof',path,'--public',pp],timeout=15)
    rows.append(dict(name=name,returncode=r.returncode,accepted=r.returncode==0,expected_accept=expect,stderr=r.stderr.decode(errors='replace')[-600:]))
def mutate(off,blob): return data[:off]+blob+data[off+len(blob):]
verify_case('honest',expect=True)
wrong=dict(pub); out=bytearray.fromhex(wrong['output']); out[0]^=1; wrong['output']=out.hex(); verify_case('wrong_output',public=wrong)
verify_case('cross_program',key=A/'vk2.bin')
cross=dict(pub); cross['program']=sha(other); verify_case('cross_program_matching_identity',public=cross,key=A/'vk2.bin')
wrong=dict(pub); wrong['input']='ff'*32; verify_case('wrong_input',public=wrong)
for off in [0,4,8,12]:
    b=bytearray(data); b[off]^=1; verify_case(f'header_flip_{off}',b)
for comp,off,tag in tags:
    if tag==0:
        for x in [2,255,4294967295]: verify_case(f'{comp}.absent_tag_{x}',mutate(off,struct.pack('<I',x)))
for s in scs:
    if len(s.get('claims',[]))>=2:
        off=s['claims'][0][0]; end=s['claims'][1][0]; b=bytearray(data); b[off:off+36],b[end:end+36]=b[end:end+36],b[off:off+36]
        verify_case(s['component']+'.'+s['name']+'.reordered_claims',b)
        break
for t in tops:
    start=t['start']; end=t['end']
    verify_case(t['component']+'.truncated',data[:end-1])
    b=bytearray(data); b[start-4:start]=struct.pack('<I',end-start+1); b[end:end]=b'\0'; verify_case(t['component']+'.trailing_byte',b)
    for off in sorted({start,min(start+16,end-1),(start+end)//2,end-1}):
        b=bytearray(data); b[off]^=1; verify_case(t['component']+f'.byte_flip_{off}',b)
# Swap complete length-prefixed sections and exchange two round messages of equal width.
t1,t2=tops[1:3]; verify_case('swap_Regs_Ram_sections',data[:t1['start']-4]+data[t2['start']-4:t2['end']]+data[t1['start']-4:t1['end']]+data[t2['end']:])
first=[x for x in atoms if x['component']=='VS' and x['name'] in ['outer[0][0][0]','outer[0][1][0]']]
if len(first)==2:
    x,y=first; b=bytearray(data); b[x['offset']:x['offset']+32],b[y['offset']:y['offset']+32]=b[y['offset']:y['offset']+32],b[x['offset']:x['offset']+32]; verify_case('swap_VS_round_coefficients',b)
verify_case('extra_empty_section',data+bytes(4)); verify_case('trailing_garbage',data+b'X')
# Deterministic spread across independently parsed typed fields (not merely file windows).
candidates=[x for x in atoms if x['kind'] in ['f128','echo128','echo256','essential'] and x['length'] in [16,32]]
for x in candidates[::max(1,len(candidates)//160)]:
    b=bytearray(data); b[x['offset']]^=1; verify_case(f"typed_flip.{x['component']}.{x['name']}",b)
for comp in ['TwistRegs','TwistRam','TapeScan','TwistState','RouterShift','RouterStore']:
    x=next(x for x in atoms if x['component']==comp and x['kind'] in ['f128','echo128'])
    b=bytearray(data); b[x['offset']+16]=1; verify_case(comp+'.nonzero_F128_high_half',b)
(A/'mutations.json').write_text(json.dumps(rows,indent=2)+'\n')
with (A/'components.csv').open('w') as f:
    w=csv.writer(f); w.writerow(['component','bytes_before','bytes_after','source','security_effect'])
    w.writerow(['header',16,16,'c3_to_bytes/ProofWriter','statement/version'])
    for t in tops: w.writerow([t['component'],t['bytes']+4,t['bytes']+4,'baseline canonical wire includes length','unchanged; audit only'])
    w.writerow(['TOTAL',len(data),len(data),'sum exact','no tuning promotion'])
zero_high=sum(16 for x in atoms if x['kind'] in ['f128','echo128'])
echo_bytes=sum(x['length'] for x in atoms if x['kind'] in ['echo128','echo256'])
manifest=dict(source_commit=checked(['git','rev-parse','HEAD'],'source-head').strip(),source_tree=checked(['git','rev-parse','HEAD^{tree}'],'source-tree').strip(),T=actual_t,retired=retired,seed_hex=seed.read_bytes().hex(),cycle_flag=4096,bytes=len(data),hashes={str(x.relative_to(ROOT)):sha(x) for x in [program,other,seed,A/'proof.bin',A/'vk.bin',A/'public.json',*bins.values(),A/'protocol-probe',P/'probe.rs',P/'audit.py']},geometry=geometry,echo_bytes=echo_bytes,mandatory_zero_high_bytes=zero_high,cases=len(rows),accepted_mutations=[x['name'] for x in rows if x['accepted'] and not x['expected_accept']],unexpected_rejections=[x['name'] for x in rows if not x['accepted'] and x['expected_accept']],platform=platform.platform(),thread_env={k:ENV[k] for k in ['RAYON_NUM_THREADS','MAGNETAR_THREADS']})
(A/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
print(json.dumps(manifest,indent=2)); print('ACCOUNTING_EXACT',len(data),'CASES',len(rows),'ACCEPTED_MUTATIONS',manifest['accepted_mutations'])
