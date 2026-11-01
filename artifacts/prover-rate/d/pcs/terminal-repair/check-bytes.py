#!/usr/bin/env python3
"""Recompute both wire ledgers from raw bytes and current emitted public geometry."""
import argparse,copy,hashlib,json,pathlib,struct

NAMES=['requested_cycles','VS','registers','RAM','tape','scan','state','shift','store','Shout','Mosaic']
def sections(raw):
    assert raw[:4]==b'MAGP' and len(raw)>=16
    pos=16; result=[]
    for name in NAMES:
        n,=struct.unpack_from('<I',raw,pos);pos+=4
        assert pos+n<=len(raw)
        result.append({'name':name,'offset':pos,'bytes':n});pos+=n
    assert pos==len(raw) and 60+sum(x['bytes'] for x in result)==len(raw)
    return result

def model(p):
    dims=p['dims'];s=p['queries'];e=p['log_inv_rate']
    assert type(s) is int and s>0 and e in [2,3,4] and dims
    assert all(type(x) is int and 0<=x<=36 for d in dims for x in d)
    assert all(sum(dims[i])==dims[i-1][0] for i in range(1,len(dims)))
    rows=sum(min(s,1<<(mu+e))*(1<<(nu+(i>0)))*16 for i,(mu,nu) in enumerate(dims))
    paths=sum(min(s,1<<(mu+e))*(mu+e)*32 for mu,nu in dims)
    b={'arm':p['arm'],'oracle':p['oracle'],'roots':32*(len(dims)-1),'rows':rows,'paths':paths,
       'rounds':96*dims[0][0],'bottom_elements':1<<dims[-1][0],
       'bottom_values':32<<dims[-1][0],'bottom_length_prefix':0,'w':32}
    b['total']=sum(b[k] for k in ['roots','rows','paths','rounds','bottom_values','bottom_length_prefix','w'])
    return b

def evaluate(d,raws=None,data=None):
    if data is None:
        data={}
        for line in (d/'byte-accounting.log').read_text().splitlines():
            if ' {' in line:
                k,v=line.split(' ',1)
                if k in ['PARAMS','LIGERITO','SOURCE','REDUCTION','JOINT_BYTES','PROOF_BYTES']:
                    data.setdefault(k,[]).append(json.loads(v))
    if raws is None:raws=[(d/'native-before-final/verifier/proof.bin').read_bytes(),(d/'native-after/verifier/proof.bin').read_bytes()]
    assert len(data['PARAMS'])==len(data['LIGERITO'])==4
    for p,b in zip(data['PARAMS'],data['LIGERITO']):assert model(p)==b
    originals=[p for p in data['PARAMS'] if p['arm']=='before'];assert len(originals)==3
    terminal=next(p for p in data['PARAMS'] if p['arm']=='after')
    ss=data['SOURCE'];assert [s['label'] for s in ss]==[0,1,2]
    for source,p in zip(ss,originals):
        mu,nu=p['dims'][0];q=min(p['queries'],1<<(mu+p['log_inv_rate']))
        assert source==dict(label=p['oracle'],queries=q,row_elements=1<<nu,path_nodes=mu+p['log_inv_rate'],rows=q*(1<<nu)*16,paths=q*(mu+p['log_inv_rate'])*32)
    result=[]
    for arm,raw in enumerate(raws):
        outer=sections(raw);m=raw[outer[-1]['offset']:];pos=0;ligs=[];prefix=0
        def skip(n):
            nonlocal pos
            assert type(n) is int and 0<=n<=len(m)-pos
            start=pos;pos+=n;return start
        def u32():return struct.unpack_from('<I',m,skip(4))[0]
        if arm==0:
            skip(32)
            for i,p in enumerate(originals):
                logbits=sum(p['dims'][0])+7
                start=pos;skip(logbits*32+32);nr=u32();assert nr==logbits;skip(nr*96)
                rs=u32();assert rs==257*32+(logbits-8)*96;skip(rs)
                length=u32();assert length==model(p)['total'];offset=skip(length)
                ligs.append({'oracle':i,'offset':outer[-1]['offset']+offset,'bytes':length})
                if i==0:rom_len=u32();rom_start=pos
                if i==1:assert pos-rom_start==rom_len
            prefix=len(m)-sum(x['bytes'] for x in ligs)
        else:
            skip(32);assert m[skip(8):pos]==b'MPC3T002'
            for p in originals:
                logbits=sum(p['dims'][0])+7
                skip(logbits*32+32+logbits*96+257*32+(logbits-8)*96)
            prefix=pos;joint=pos;assert m[skip(8):pos]==b'MTPCSv02';skip(32)
            for source in ss:
                skip(source['rows']+source['paths'])
            jb=data['JOINT_BYTES'][0]
            joint_log=max(5,(sum(1<<p['dims'][0][0] for p in originals)-1).bit_length())
            assert jb['joint_rounds']==96*joint_log and sum(terminal['dims'][0])==joint_log+1
            skip(jb['joint_rounds']);skip(32)
            tb=model(terminal);offset=skip(tb['total']);ligs.append({'oracle':0,'offset':outer[-1]['offset']+offset,'bytes':tb['total']})
            assert jb['terminal']==tb['total'] and jb['terminal_bottom_elements']==tb['bottom_elements']
            assert jb['terminal_bottom_bytes']==tb['bottom_values'] and jb['terminal_bottom_length_prefix']==0
            assert jb['source_rows']==sum(s['rows'] for s in ss) and jb['source_paths']==sum(s['paths'] for s in ss)
            assert jb['framing']==40 and jb['joint_value']==32
            assert jb['total']==pos-joint==40+jb['source_rows']+jb['source_paths']+jb['joint_rounds']+32+tb['total']
        assert pos==len(m)
        claimed=data['PROOF_BYTES'][arm];assert claimed['proof']==len(raw) and claimed['mosaic']==len(m) and claimed['prefix']==prefix
        assert claimed['terminal_arguments']==len(ligs)==(3 if arm==0 else 1)
        logt,retired=struct.unpack_from('<II',raw,8);assert claimed['log_t']==logt and claimed['retired']==retired
        assert claimed['requested']==struct.unpack_from('<I',raw,20)[0]
        result.append(dict(total_bytes=len(raw),framing_bytes=60,sections=outer,ligerito=ligs,proof_sha256=hashlib.sha256(raw).hexdigest()))
    assert [s['bytes'] for s in result[0]['sections'][:-1]]==[s['bytes'] for s in result[1]['sections'][:-1]]
    delta=len(raws[1])-len(raws[0]);assert delta==result[1]['sections'][-1]['bytes']-result[0]['sections'][-1]['bytes']
    for name in ['public.json','vk.bin']:
        assert (d/'native-before-final/verifier'/name).read_bytes()==(d/'native-after/verifier'/name).read_bytes()
    assert (d/'native-before-final/producer/seed.bin').read_bytes()==(d/'native-after/producer/seed.bin').read_bytes()
    return dict(before=result[0],after=result[1],delta_bytes=delta,root_model='current canonical modeled_bytes_per_opening',scope='Wire conservation only; no extractor/NI/security theorem'),data,raws

def main():
    ap=argparse.ArgumentParser();ap.add_argument('directory',type=pathlib.Path);ap.add_argument('--out',type=pathlib.Path);ap.add_argument('--calibrate',action='store_true');a=ap.parse_args()
    result,data,raws=evaluate(a.directory)
    if a.calibrate:
        bad=copy.deepcopy(data);bad['LIGERITO'][-1]['bottom_values']-=32
        for label,inputs,ledger in [('missing-terminal-ledger',raws,bad),('missing-terminal-wire',[raws[0],raws[1][:-64]+raws[1][-32:]],data),('truncated-source-wire',[raws[0],raws[1][:-1]],data)]:
            try:evaluate(a.directory,inputs,ledger)
            except (AssertionError,IndexError,struct.error):print('BYTE_DEGRADED_REJECTED',label)
            else:raise AssertionError('degraded byte evidence accepted: '+label)
    if a.out:a.out.write_text(json.dumps(result,indent=2)+'\n')
    print('PYTHON_WIRE_CONSERVATION_PASS',json.dumps({'before':result['before']['total_bytes'],'after':result['after']['total_bytes'],'delta':result['delta_bytes']}))
if __name__=='__main__':main()
