#!/usr/bin/env python3
"""Strict source-matched C3 Mosaic wire census; rejects truncated/trailing input."""
import argparse, collections, hashlib, importlib.util, json, pathlib, struct
spec=importlib.util.spec_from_file_location('audit',pathlib.Path(__file__).with_name('ligerito-audit.py'))
audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)
class Reader:
    def __init__(self,b):self.b=b;self.p=0
    def take(self,n):
        if n<0 or self.p+n>len(self.b):raise ValueError('truncated')
        b=self.b[self.p:self.p+n];self.p+=n;return b
    def u32(self):return int.from_bytes(self.take(4),'little')
    def done(self):
        if self.p!=len(self.b):raise ValueError('trailing')
def sha(b):return hashlib.sha256(b).hexdigest()
def lig(b,n):
    d=audit.chosen(n);c=audit.census(d)
    if len(b)!=c['total_bytes']:raise ValueError('Ligerito size mismatch')
    r=Reader(b);r.take(c['roots_bytes'])
    for l in c['levels']:
        raw=r.take(l['row_bytes'])
        fields=[raw[i:i+16] for i in range(0,len(raw),16)]
        cnt=collections.Counter(fields)
        l['zero_field_count']=cnt[bytes(16)]
        l['field_count']=len(fields)
        l['unique_fields']=len(cnt)
        l['duplicate_fields']=len(fields)-len(cnt)
        l['zero_bitmap_candidate_bytes']=(len(fields)+7)//8+(len(fields)-cnt[bytes(16)])*16
        l['fixed_dictionary_candidate_bytes']=len(cnt)*16+len(fields)*max(1,((len(cnt)-1).bit_length()+7)//8)
    for l in c['levels']:r.take(l['path_bytes'])
    r.take(c['sumcheck_bytes']);r.take(32);r.done()
    return dict(n=n,dims=d,sha256=sha(b),**c)
def opening(r,l,cm):
    start=r.p
    if cm:r.take(32)
    r.take(l*32);r.take(32)
    rounds=r.u32()
    if rounds!=l:raise ValueError('batch rounds')
    r.take(rounds*96)
    rslen=r.u32();rs=r.take(rslen)
    if rslen!=8192+(l-8)*96+32:raise ValueError('ring-switch size')
    liglen=r.u32();lg=r.take(liglen)
    c=lig(lg,l-7)
    return dict(total_bytes=r.p-start,l=l,commitment_bytes=32 if cm else 0,
                batch_point_bytes=l*32,batch_value_bytes=32,batch_count_bytes=4,
                batch_sumcheck_bytes=rounds*96,ring_length_bytes=4,
                ring_array_bytes=8192,ring_sumcheck_bytes=(l-8)*96,ring_terminal_bytes=32,
                ligerito_length_bytes=4,ligerito=c)
def analyze(proof,vk):
    r=Reader(proof)
    if r.take(4)!=b'MAGP':raise ValueError('magic')
    version=r.u32();logt=r.u32();retired=r.u32()
    names=['VS','TwistRegs','TwistRam','TwistTape','TapeScan','TwistState','RouterShift','RouterStore','Shout','Mosaic']
    sections=[]
    for name in names:
        length=r.u32();off=r.p;b=r.take(length)
        sections.append(dict(name=name,offset=off,bytes=length))
        if name=='Mosaic':mosaic=b
    r.done()
    a=int.from_bytes(vk[75:79],'little');cols=int.from_bytes(vk[79:83],'little')
    lw=int.from_bytes(vk[115:119],'little')
    candidates=[]
    for l in range(13,44):
        try:
            mr=Reader(mosaic);g=opening(mr,l,True)
            rom_len=mr.u32();rr=Reader(mr.take(rom_len))
            rom=opening(rr,max(13,a+(cols-1).bit_length()),False);rr.done()
            ram_len=mr.u32();rr=Reader(mr.take(ram_len))
            ram=opening(rr,lw+6,False);rr.done();mr.done()
            candidates.append((g,rom,ram))
        except (ValueError,IndexError):pass
    if len(candidates)!=1:raise ValueError('Mosaic geometry ambiguous/missing')
    g,rom,ram=candidates[0]
    assert sum(x['bytes'] for x in sections)+16+4*len(sections)==len(proof)
    assert g['total_bytes']+rom['total_bytes']+ram['total_bytes']+8==len(mosaic)
    return dict(proof_bytes=len(proof),proof_sha256=sha(proof),vk_bytes=len(vk),vk_sha256=sha(vk),
                version=version,log_trace=logt,padded_trace=1<<logt,retired_header=retired,
                section_prefix_bytes=4*len(sections),header_bytes=16,sections=sections,
                mosaic_bytes=len(mosaic),mosaic_nested_length_bytes=8,G=g,ROM=rom,RAM0=ram,
                accounting_exact=True)
if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--proof',type=pathlib.Path,required=True);ap.add_argument('--vk',type=pathlib.Path,required=True);ap.add_argument('--output',type=pathlib.Path,required=True)
    a=ap.parse_args();p=a.proof.read_bytes();v=a.vk.read_bytes();data=analyze(p,v)
    for bad in [p[:-1],p+b'\0',bytes(len(p))]:
        try:analyze(bad,v)
        except (ValueError,AssertionError):continue
        raise AssertionError('degraded input accepted')
    data['truncated_trailing_blank_rejected']=True
    a.output.write_text(json.dumps(data,indent=2)+'\n')
    print('OPENING_ACCOUNTING_EXACT proof_bytes='+str(len(p))+' mosaic_bytes='+str(data['mosaic_bytes'])+' malformed_canaries=3/3')

