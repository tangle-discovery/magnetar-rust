#!/usr/bin/env python3
"""Independent frame, SHA256-chain, and event-order oracle; no Rust helper import."""
import pathlib,struct,hashlib,json,copy,re,sys
HERE=pathlib.Path(__file__).resolve().parent
RUN=pathlib.Path(sys.argv[1]) if len(sys.argv)>1 else HERE/'run'
DOM={'BT':0x510001,'BO':0x510002,'BR':0x510003,'BI':0x510004,'ST':0x520001,'SO':0x520002,'SR':0x520003,'SI':0x520004,'TB':0x530001,'TF':0x530002,'I':0x530003,'B':0x530004,'F':0x530005,'A':0x530006,'IN':0x530007}
def u64(n):return struct.pack('<Q',n)
def enc(d,ctx,shape,r,values):
    assert len(values)%32==0
    return b'MAGNETAR-FS-FRAME-V1'+struct.pack('<I',d)+u64(len(ctx))+ctx+u64(len(shape))+b''.join(map(u64,shape))+u64(r)+u64(len(values)//32)+values
def read(path):
    events=[];expected=[]
    for line in path.read_text().splitlines():
        p=line.split()
        if p[0] in ['A','D']:events.append((p[0],int(p[1]),bytes.fromhex(p[2])))
        elif p[0]=='E':
            d=int(p[1]);ctx=p[2].encode();shape=list(map(int,p[3].split(',')));r=int(p[4]);values=bytes.fromhex(p[5]);expected.append((d,ctx,shape,r,values))
    return events,expected
def abs_hash(state,d,b):return hashlib.sha256(b'MAGNETAR-ABS'+struct.pack('>II',d,len(b))+b+state).digest()
def draw(state,d,counter):return hashlib.sha256(b'MAGNETAR-CHAL'+struct.pack('>I',d)+state+struct.pack('>I',counter)).digest()
ps=hashlib.sha256(b'MAGNETAR-TSmagnetar-m3-c3-early-v1').digest()
prefix,unused=read(RUN/'prefix.trace')
for typ,d,b in prefix:
    if typ=='A':ps=abs_hash(ps,d,b)
    else:assert draw(ps,d,0)==b,'extracted prefix disagrees with independent SHA256'
prefix_state=ps

def check(events,ex,name):
    actual=[(d,b) for typ,d,b in events if typ=='A']
    want=[(d,enc(d,ctx,shape,r,values)) for d,ctx,shape,r,values in ex]
    assert actual==want, f'frame bytes: {name}'
    # Execute exact call schedule independently of the transcript helper.
    a=lambda i: ('A',ex[i][0])
    d=lambda key: ('D',DOM[key])
    if name=='base':
        seq=[d('BT')]*2+sum(([a(i),d('BO')] for i in range(2)),[])+[a(2),d('BR')]+sum(([a(i),d('BI')] for i in range(3,5)),[])+[a(5)]
    elif name.startswith('simd-'):
        s=int(name.split('-')[1]);n=s+2
        seq=[d('ST')]*n+sum(([a(i),d('SO')]for i in range(n)),[])+[a(n),d('SR')]+sum(([a(i),d('SI')]for i in range(n+1,n+3)),[])+[a(n+3)]
    elif name.startswith('virtual-'):
        s=int(name.split('-')[1]);n=s+2
        seq=[d('TB')]*n+[d('TF')]*n
        for i in range(n):seq+=[a(2*i),a(2*i+1)]+([d('I')] if i<s else [d('B'),d('F')])
        seq+=[a(2*n)]+[d('A')]*6+sum(([a(2*n+1+i),d('IN')]for i in range(2)),[])+[a(2*n+3)]
    else:seq=sum(([a(i),('D',ex[i][0])]for i in range(len(ex))),[])
    assert [(t,d)for t,d,b in events]==seq, f'call order: {name}'
    state=prefix_state;counter=0
    for typ,dom,b in events:
        if typ=='A':state=abs_hash(state,dom,b)
        else:
            assert len(b)==32 and draw(state,dom,counter)==b,f'SHA256 challenge mismatch {name}:{counter}'
            counter+=1
    return {'frames':len(actual),'draws':counter,'trace_sha256':hashlib.sha256((RUN/(name+'.trace')).read_bytes()).hexdigest(),'final_state':state.hex()}
results={};mutant_checks=0
for path in sorted(RUN.glob('*.trace')):
    if path.name=='prefix.trace':continue
    events,ex=read(path);results[path.stem]=check(events,ex,path.stem)
    # Ruler calibration: omit a message, delay it until after its draw,
    # truncate its high limb, and flip each byte of every emitted frame.
    for i,(typ,d,b)in enumerate(events):
        if typ!='A':continue
        bad=events[:i]+events[i+1:]
        try:check(bad,ex,path.stem)
        except AssertionError:mutant_checks+=1
        else:raise AssertionError('missing absorb accepted by oracle')
        for k in range(len(b)):
            q=bytearray(b);q[k]^=1;bad=list(events);bad[i]=('A',d,bytes(q))
            try:check(bad,ex,path.stem)
            except AssertionError:mutant_checks+=1
            else:raise AssertionError('one-byte frame alteration accepted')
        bad=list(events);bad[i]=('A',d,b[:-16])
        try:check(bad,ex,path.stem)
        except AssertionError:mutant_checks+=1
        else:raise AssertionError('high limb truncation accepted')
        if i+1<len(events):
            bad=list(events);bad[i],bad[i+1]=bad[i+1],bad[i]
            try:check(bad,ex,path.stem)
            except AssertionError:mutant_checks+=1
            else:raise AssertionError('delayed absorb accepted')
# Verify distinct active registry domains against exact tested source.
repo=HERE.parents[3]
registry=(repo/'.route-a-repair/crates/mhash/src/dom.rs').read_text()
names=['SPARTAN_TAU','SPARTAN_OUTER','SPARTAN_R','SPARTAN_INNER','SIMD_TAU','SIMD_OUTER','SIMD_R','SIMD_INNER','VS_TAU_BIN','VS_TAU_FLD','VS_RINST','VS_RROW_BIN','VS_RROW_FLD','VS_ALPHA','VS_INNER']
reg={n:int(v.replace('_',''),16)for n,v in re.findall(r'pub const (\w+): u32 = 0x([0-9a-fA-F_]+);',registry)}
assert [reg[n]for n in names]==list(DOM.values()),'active domain registry mismatch'
for key,value in DOM.items():assert len([v for v in DOM.values()if v==value])==1
out={'kind':'evidence','tested_source':'3f5e98cde2fa3ebee842fc743e9dcc1bb3e0218d','prefix_c3':'d311d445a48eaeff29d26520b190848a7e134edd','prefix_state_sha256':prefix_state.hex(),'cases':results,'calibration_rejects':mutant_checks,'frames':sum(r['frames']for r in results.values()),'challenge_recomputations':sum(r['draws']for r in results.values()),'limits':'Shares production field arithmetic; separate Python hashlib SHA256/frame oracle. Toy relations and fixed precommitted cm_G fixture; no C3 CLI integration verdict.'}
(HERE/'oracle.json').write_text(json.dumps(out,indent=2)+'\n')
print('INDEPENDENT_FRAME_ORDER_SHA256_PASS',len(results),'cases',out['frames'],'frames',out['challenge_recomputations'],'draws','calibration_rejects',mutant_checks)
