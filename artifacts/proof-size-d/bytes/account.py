#!/usr/bin/env python3
"""Source-derived, read-only C3 byte partition. No production codec changes.

Every leaf is an actual contiguous range in proof.bin, including every u32.
Geometry comes from the source-linked native_receipt diagnostic and frozen VK.
This measures encoding, never cryptographic soundness.
"""
import argparse, collections, hashlib, json, struct
from pathlib import Path

class Reader:
    def __init__(self, data, leaves, label, start=0, end=None):
        self.data, self.leaves, self.label = data, leaves, label
        self.start = self.pos = start
        self.end = len(data) if end is None else end
    def take(self, n, name, kind):
        if n < 0 or self.pos + n > self.end:
            raise ValueError(f'{self.label}/{name}: truncated at {self.pos}, need {n}, end {self.end}')
        p = self.pos; self.pos += n
        if n: self.leaves.append(dict(label=self.label+'/'+name, offset=p, bytes=n, kind=kind))
        return self.data[p:self.pos]
    def u32(self, name): return struct.unpack('<I', self.take(4,name,'u32'))[0]
    def fields(self, n, name): self.take(n*32,name,'F256')
    def vec(self, name):
        n=self.u32(name+'_count'); self.fields(n,name); return n
    def sub(self, n, name):
        if n < 0 or self.pos+n > self.end: raise ValueError(f'{name}: truncated subframe')
        r=Reader(self.data,self.leaves,self.label+'/'+name,self.pos,self.pos+n)
        self.pos+=n; return r
    def blob(self, name): return self.sub(self.u32(name+'_bytes'),name)
    def done(self):
        if self.pos!=self.end: raise ValueError(f'{self.label}: {self.end-self.pos} unpartitioned bytes')

def rounds(r, label):
    n=r.u32(label+'_rounds')
    for i in range(n): r.vec(f'{label}_round_{i}')
    return n

def sc(r, label, bound=True):
    rounds(r,label)
    n=r.u32(label+'_terminal_count')
    if bound:
        for i in range(n):
            r.u32(f'{label}_polyid_{i}'); r.fields(1,f'{label}_terminal_{i}')
        r.vec(label+'_rho')
    else: r.fields(n,label+'_terminals')

def vs(r):
    rounds(r,'outer0'); rounds(r,'outer1');r.fields(6,'outer_terminal_values')
    rounds(r,'inner');r.fields(1,'v_w');r.vec('v_seg');r.done()

def twist(r, versioned=True):
    if versioned and r.u32('codec_version')!=2:raise ValueError('requires full F256 Twist v2')
    r.fields(6,'q');r.vec('r_j');r.vec('prior')
    for i in range(r.u32('i2_count')):sc(r,f'i2_{i}')
    sc(r,'i3')
    for i in range(r.u32('i1_count')):sc(r,f'i1_{i}')
    r.vec('ram0_iota')
    for i in range(r.u32('incw_count')):r.vec(f'incw_{i}')
    f=r.u32('fresh_flag')
    if f not in (0,1):raise ValueError('invalid fresh flag')
    if f:r.fields(6,'fresh_q');r.vec('fresh_r_j');r.fields(65,'fresh_v_bits')
    for i in range(r.u32('onehot_outer_count')):
        for j in range(r.u32(f'onehot_{i}_count')):
            n=r.u32(f'onehot_{i}_{j}_r_count');r.fields(2*n+1,f'onehot_{i}_{j}_r_rprime_C');sc(r,f'onehot_{i}_{j}')
    for i in range(r.u32('nonempty_outer_count')):
        for j in range(r.u32(f'nonempty_{i}_count')):sc(r,f'nonempty_{i}_{j}')
    for i in range(r.u32('bitbind_count')):
        r.vec(f'bitbind_{i}_gamma');r.vec(f'bitbind_{i}_bits');sc(r,f'bitbind_{i}')
    r.done()

def sc_list(r, tape=False, historical=False):
    if tape:
        if historical:r.take(16,'d4','F128')
        else:r.fields(1,'d4')
    for i in range(r.u32('sc_count')):
        s=r.blob(f'sc_{i}');sc(s,'sc',False);s.done()
    r.done()

def state(r, lt, historical=False):
    if historical:
        r.fields(2*r.u32('round_count'),'round_messages');r.vec('bits');r.done();return
    if r.u32('container_version')!=1:raise ValueError('state container version')
    s=r.blob('final_state')
    if s.u32('codec_version')!=2:raise ValueError('state F256 version')
    s.fields(2*s.u32('round_count'),'round_messages');s.vec('bits');s.done()
    s=r.blob('continuity');s.fields(1,'input_value');s.fields(3*lt,'round_messages');s.fields(1,'output_value');s.done();r.done()

def router(r, shift, historical=False):
    if not historical and r.u32('codec_version')!=2:raise ValueError('router F256 version')
    if shift:r.fields(1,'y_claim')
    sc(r,'sc');r.fields(33 if shift else 5,'input_selector_values');r.done()

def ligerito(r, p):
    dims=p['dims'];r.take((len(dims)-1)*32,'folded_roots','hash')
    levels=[]
    for i,(mu,nu) in enumerate(dims):
        q=min(p['queries'],1<<(mu+p['log_inv_rate']));cols=1<<(nu+(i>0))
        r.take(q*cols*16,f'level_{i}_rows','F128')
        levels.append(dict(level=i,mu=mu,nu=nu,queries=q,columns_F128=cols,row_bytes=q*cols*16,
                           path_depth=mu+p['log_inv_rate'],path_bytes=q*(mu+p['log_inv_rate'])*32))
    for lv in levels:r.take(lv['path_bytes'],f'level_{lv["level"]}_paths','merkle_path')
    r.fields(dims[0][0]*3,'sumcheck_rounds');r.fields(1,'w');r.done()
    return levels

def opening(r, l, params, top=False):
    start=r.pos
    if top:r.take(32,'cm_G','hash')
    r.fields(l,'batch_point');r.fields(1,'batch_value')
    n=r.u32('batch_round_count')
    if n!=l:raise ValueError('batch geometry mismatch')
    r.fields(3*n,'batch_round_messages')
    s=r.blob('ring_switch');rsn=s.end-s.start
    if (rsn-8192-32)%96:raise ValueError('ring switch length')
    s.fields(256,'s');s.fields((rsn-8192-32)//32,'rounds');s.fields(1,'final');s.done()
    s=r.blob('ligerito');ln=s.end-s.start
    levels=ligerito(s,params[str(l-7)])
    return dict(bytes=r.pos-start,log_bits=l,ring_switch_bytes=rsn,ligerito_bytes=ln,levels=levels)

def account(proof, vk, log_bits, params, historical=False):
    b=proof;leaves=[];r=Reader(b,leaves,'proof')
    if r.take(4,'magic','magic')!=b'MAGP':raise ValueError('MAGP magic')
    version=r.u32('version')
    if version!=1:raise ValueError('proof version')
    lt=r.u32('log2_T');retired=r.u32('retired')
    if len(vk)!=155 or vk[:4]!=b'MAGV':raise ValueError('VK geometry')
    a_rom,cols=struct.unpack_from('<II',vk,75);ram_words=struct.unpack_from('<I',vk,115)[0]
    rom_log=max(13,a_rom+(cols-1).bit_length())
    sections=[];pcs=[];requested=None
    names=['VS','registers','RAM','tape','scan','state','shift','store','Shout','Mosaic']
    if not historical:names.insert(0,'requested_cycles')
    for name in names:
        s=r.blob(name);n=s.end-s.start
        if name=='requested_cycles':requested=s.u32('budget');s.done()
        elif name=='VS':vs(s)
        elif name in ('registers','RAM','scan'):twist(s,not historical)
        elif name in ('tape','Shout'):sc_list(s,name=='tape',historical)
        elif name=='state':state(s,lt,historical)
        elif name in ('shift','store'):router(s,name=='shift',historical)
        elif name=='Mosaic':
            pcs.append(dict(label='G',**opening(s,log_bits,params,True)))
            rom=s.blob('ROM');pcs.append(dict(label='ROM',**opening(rom,rom_log,params)));rom.done()
            ram=s.sub(s.end-s.pos,'RAM0');pcs.append(dict(label='RAM0',**opening(ram,ram_words+6,params)));ram.done();s.done()
        sections.append(dict(name=name,offset=s.start,bytes=n))
    r.done()
    pos=0;counts=collections.Counter()
    for leaf in sorted(leaves,key=lambda x:x['offset']):
        if leaf['offset']!=pos:raise ValueError(f'gap/overlap at {pos}')
        pos+=leaf['bytes'];counts[leaf['kind']]+=leaf['bytes']
    framing=16+4*len(names)
    if pos!=len(b) or sum(x['bytes'] for x in sections)+framing!=len(b):raise ValueError('byte conservation')
    return dict(total_bytes=len(b),proof_sha256=hashlib.sha256(b).hexdigest(),proof_version=version,
                requested_cycles=requested,retired_rv64i=retired,padded_micro_rows=1<<lt,
                framing_bytes=framing,section_payload_bytes=sum(x['bytes'] for x in sections),sections=sections,
                codec_bytes=dict(counts),PCS_openings=pcs,evaluation_arguments_total=3,
                leaves=leaves,conservation=True,scope='encoding only; security premises remain open')

def main():
    p=argparse.ArgumentParser();p.add_argument('--proof',type=Path,required=True);p.add_argument('--vk',type=Path,required=True)
    p.add_argument('--params',type=Path,required=True);p.add_argument('--mosaic-log-bits',type=int,required=True)
    p.add_argument('--historical-rc121',action='store_true');p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    params={str(x['n']):x for x in map(json.loads,a.params.read_text().splitlines())}
    d=account(a.proof.read_bytes(),a.vk.read_bytes(),a.mosaic_log_bits,params,a.historical_rc121)
    a.out.write_text(json.dumps(d,indent=2)+'\n');print('BYTE_PARTITION_PASS',d['total_bytes'],len(d['leaves']))

if __name__=='__main__':main()
