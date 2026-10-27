#!/usr/bin/env python3
"""Read-only C3 byte ledger for the a19cd9f/5a0224f wire format.

This is a structural parser, NOT a cryptographic verifier. All offsets are
absolute, half-open, non-overlapping ranges. No proof serializer is provided.
The format has ten positional sections (wire.rs's nine IDs are stale).
Requires vk and public output to derive the unencoded PCS geometries.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import random
import struct
import sys

SECTIONS = ('VS', 'TwistRegs', 'TwistRam', 'Tape', 'TapeScan', 'State',
            'RouterShift', 'RouterStore', 'Shout', 'Mosaic')


class Invalid(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Invalid(message)


class Reader:
    def __init__(self, data, ranges, start=0, end=None, name='proof'):
        self.data, self.ranges, self.pos = data, ranges, start
        self.end = len(data) if end is None else end
        self.name = name

    def take(self, n, name, kind):
        require(0 <= n <= self.end - self.pos,
                f'{self.name}.{name} at {self.pos}: need {n}, have {self.end-self.pos}')
        start = self.pos
        self.pos += n
        if n:
            self.ranges.append(dict(start=start, end=self.pos, bytes=n,
                                    path=f'{self.name}.{name}', category=kind))
        return self.data[start:self.pos]

    def u32(self, name, expected=None, kind='framing'):
        value = struct.unpack('<I', self.take(4, name, kind))[0]
        require(expected is None or value == expected,
                f'{self.name}.{name}: {value} != {expected}')
        return value

    def count(self, name, minimum=4, expected=None):
        value = self.u32(name, expected)
        require(value <= (self.end-self.pos)//minimum,
                f'{self.name}.{name}: count {value} cannot fit')
        return value

    def fields(self, n, name, embedded=False, width=32):
        b = self.take(n*width, name, 'K-in-F256' if embedded else f'F{width*8}')
        if embedded:
            require(all(b[i+16:i+32] == bytes(16) for i in range(0, len(b), 32)),
                    f'{self.name}.{name}: nonzero F256 high limb for embedded K')

    def vector(self, name, embedded=False):
        n = self.count(name+'.count', 32)
        self.fields(n, name+'.values', embedded)
        return n

    def sub(self, name):
        n = self.count(name+'.length', 1)
        r = Reader(self.data, self.ranges, self.pos, self.pos+n, self.name+'.'+name)
        self.pos += n
        return r

    def done(self):
        require(self.pos == self.end,
                f'{self.name}: trailing {self.end-self.pos} bytes at {self.pos}')


def rounds(r, name, embedded=False):
    for i in range(r.count(name+'.count')):
        r.vector(f'{name}[{i}]', embedded)


def bound_sc(r, name):
    rounds(r, name+'.rounds', True)
    for i in range(r.count(name+'.claims.count', 36)):
        r.u32(f'{name}.claims[{i}].id', kind='claim-id')
        r.fields(1, f'{name}.claims[{i}].value', True)
    r.vector(name+'.rho', True)


def twist(r):
    r.fields(6, 'q', True)
    r.vector('r_j', True)
    r.vector('prior', True)
    for i in range(r.count('i2.count')):
        bound_sc(r, f'i2[{i}]')
    bound_sc(r, 'i3')
    for i in range(r.count('i1.count')):
        bound_sc(r, f'i1[{i}]')
    r.vector('ram0_iota', True)
    for i in range(r.count('incw_bits.count')):
        r.vector(f'incw_bits[{i}]', True)
    fresh = r.u32('fresh.tag')
    require(fresh in (0, 1), f'{r.name}: invalid option tag {fresh}')
    if fresh:
        r.fields(6, 'fresh.q', True)
        r.vector('fresh.j', True)
        r.fields(1, 'fresh.v', True)
        r.fields(64, 'fresh.bits', True)
    for i in range(r.count('onehot.count')):
        for j in range(r.count(f'onehot[{i}].count')):
            p = f'onehot[{i}][{j}]'
            n = r.count(p+'.point_count', 64)
            r.fields(n, p+'.r', True)
            r.fields(n, p+'.r_prime', True)
            r.fields(1, p+'.big_c', True)
            bound_sc(r, p+'.sc')
    for i in range(r.count('nonempty.count')):
        for j in range(r.count(f'nonempty[{i}].count')):
            bound_sc(r, f'nonempty[{i}][{j}]')
    for i in range(r.count('bitbind.count')):
        p = f'bitbind[{i}]'
        r.vector(p+'.gamma', True)
        r.vector(p+'.bits', True)
        bound_sc(r, p+'.sc')
    r.done()


def sc_list(r, tape=False):
    if tape:
        r.fields(1, 'd4', width=16)
    for i in range(r.count('scs.count')):
        s = r.sub(f'scs[{i}]')
        rounds(s, 'rounds')
        s.vector('finals')
        s.done()
    r.done()


def ceil_log2(n):
    return (max(n, 1)-1).bit_length()


def mosaic_log(a, t, outlen):
    # marith Layout registry v2, pcs::mosaic_layout_for, c3::stage_extra_lens.
    widths = [a,178+2*a,64,64,64,64,30,64,64,a+33,a+33,6257,48,128,5,69,a+33]
    pinned = {0,1,6,9,10,15,16}
    cursor = 0
    spans = []
    for i, w in enumerate(widths):
        alloc = 1 << ceil_log2(w)
        gran = alloc if i in pinned or alloc <= 128 else 128
        cursor = (cursor+gran-1)//gran*gran
        span = alloc if i in pinned else w
        spans.append(span)
        cursor += span
    q = ceil_log2(outlen)
    lens = [t+5]*4 + [t+6,q+3,t+4,t+8,t+6,t+6] + [t+4]*q
    lens += [t+a] + [t+3]*6 + [t+6] + [t+9]*6 + [t+6,t+1,t+1,t+6]
    total = (sum(spans) << t) + sum(1 << n for n in lens)
    return max(t+ceil_log2(cursor), max(lens), ceil_log2(total))


def schedule(n):
    require(6 <= n <= 36, f'PCS log length {n} outside pinned envelope')
    candidates = []
    def extend(d):
        for nu in range(3, 6):
            nxt = d+[(d[-1][0]-nu, nu)]
            if nxt[-1][0] <= 15:
                candidates.append(nxt)
            else:
                extend(nxt)
    for nu in range(6, 9):
        if nu > n:
            continue
        d = [(n-nu, nu)]
        if n-nu <= 12:
            candidates.append(d)
        else:
            extend(d)
    def cost(d):
        # The scheduler models all149 queries even when codeword is smaller.
        return (sum(149*(16*(1 << (nu+(i>0)))+32*(mu+3))
                    for i,(mu,nu) in enumerate(d)) + 96*d[0][0]+32*len(d))
    candidates = [d for d in candidates if len(d) <= (4 if n >= 34 else 3)]
    return min(candidates, key=lambda d: (cost(d),d))


def ligerito(r, n):
    dims = schedule(n)
    for i in range(len(dims)-1):
        r.take(32, f'root[{i}]', 'digest')
    levels = []
    for i,(mu,nu) in enumerate(dims):
        s = min(149, 1 << (mu+3))
        cols = 1 << (nu+(i>0))
        for j in range(s):
            r.fields(cols, f'level[{i}].row[{j}]', width=16)
        levels.append(dict(mu=mu,nu=nu,queries=s,columns=cols,
                           row_bytes=s*cols*16,path_bytes=s*(mu+3)*32))
    for i,v in enumerate(levels):
        for j in range(v['queries']):
            r.take((v['mu']+3)*32, f'level[{i}].path[{j}]', 'digest')
    r.fields(3*dims[0][0], 'rounds')
    r.fields(1, 'w')
    r.done()
    return levels


def opening(r, l, commitment=False):
    start = r.pos
    if commitment:
        r.take(32, 'cm_G', 'digest')
    r.fields(l, 'batch.r_G')
    r.fields(1, 'batch.v_G')
    nr = r.count('batch.round_count',96,expected=l)
    r.fields(3*nr, 'batch.rounds')
    rs = r.sub('ringswitch')
    require(rs.end-rs.pos == 8192+96*(l-8)+32,
            f'{rs.name}: length does not match {l-8} rounds')
    rs.fields(256, 's')
    rs.fields(3*(l-8), 'rounds')
    rs.fields(1, 'final')
    rs.done()
    lig = r.sub('ligerito')
    lig_start = lig.pos
    levels = ligerito(lig, l-7)
    return dict(start=start,end=r.pos,bytes=r.pos-start,bit_table_log=l,
                ligerito_bytes=lig.end-lig_start,levels=levels)


def parse(data, vk, outlen):
    require(len(vk)==155 and vk[:4]==b'MAGV', 'invalid vk framing')
    require(struct.unpack_from('<I',vk,4)[0]==1, 'unsupported vk version')
    require(struct.unpack_from('<H',vk,8)[0]==120 and vk[10]==1, 'unsupported C3 vk')
    a,cols = struct.unpack_from('<II',vk,75)
    ramlog = struct.unpack_from('<I',vk,115)[0]
    require(1 <= a <= 30 and cols == 178+2*a and 7 <= ramlog <= 34,
            'invalid C3 vk geometry')
    require(0 <= outlen <= 1 << 20, 'output length outside ABI')
    ranges, sections, openings = [], [], {}
    r = Reader(data,ranges)
    require(r.take(4,'magic','header')==b'MAGP', 'bad proof magic')
    r.u32('version',1,kind='header')
    t = r.u32('log2_T',kind='header')
    retired = r.u32('retired',kind='header')
    require(t <= 24 and 0 < retired <= 1 << t, 'invalid trace/retired dimensions')
    require(outlen <= (1 << t)*8, 'output exceeds tape capacity')
    for name in SECTIONS:
        s = r.sub(name)
        sections.append(dict(name=name,start=s.pos,end=s.end,bytes=s.end-s.pos))
        if name=='VS':
            rounds(s,'outer[0]'); rounds(s,'outer[1]')
            s.fields(6,'v')
            rounds(s,'inner')
            s.fields(1,'v_w'); s.vector('v_seg'); s.done()
        elif name in ('TwistRegs','TwistRam','TapeScan'):
            twist(s)
        elif name in ('Tape','Shout'):
            sc_list(s, name=='Tape')
        elif name=='State':
            s.fields(2*s.count('round_count',64),'rounds',True)
            s.vector('bits',True); s.done()
        elif name=='RouterShift':
            s.fields(1,'y',True); bound_sc(s,'sc')
            s.fields(33,'rs1v_hlo_hhi',True); s.done()
        elif name=='RouterStore':
            bound_sc(s,'sc'); s.fields(5,'lb',True); s.done()
        else:
            l = mosaic_log(a,t,outlen)
            openings['G'] = opening(s,l,True)
            rom = s.sub('ROM')
            openings['ROM'] = opening(rom,max(13,a+ceil_log2(cols)))
            rom.done()
            openings['RAM0'] = opening(s,ramlog+6)
            s.done()
    r.done()
    pos = 0
    for span in ranges:
        require(span['start']==pos, 'range gap/overlap')
        pos=span['end']
    require(pos==len(data) and sum(x['bytes'] for x in ranges)==len(data),
            'byte accounting mismatch')
    # Reconstruction uses original slices only; never emits a changed proof.
    require(b''.join(data[x['start']:x['end']] for x in ranges)==data,
            'range reconstruction mismatch')
    cats = Counter()
    for x in ranges:
        cats[x['category']] += x['bytes']
    return dict(schema='magnetar-c3-byte-ledger-v1',validation='STRUCTURAL_ONLY',
                format_source='a19cd9f/5a0224f',serialized_bytes=len(data),
                categorized_bytes=pos,sha256=hashlib.sha256(data).hexdigest(),
                log2_T=t,padded_T=1<<t,retired=retired,virtual_cycles='UNKNOWN',
                output_bytes=outlen,queries=149,rate='1/8',security_acceptance='UNKNOWN',
                sections=sections,openings=openings,categories=dict(cats),ranges=ranges)


def scenarios(data,vk,outlen):
    good=parse(data,vk,outlen)
    cases=[]
    cuts={0,1,4,8,12,15,len(data)-1}
    for x in good['sections']:
        cuts.update((x['start']-1,x['start'],x['end']-1))
    cases += [(f'truncate@{k}', data[:k]) for k in sorted(cuts) if k<len(data)]
    cases += [('trailing-byte',data+b'\0'),('trailing-empty-section',data+bytes(4))]
    # Every serialized length/count, not only top-level framing, gets max-u32.
    for x in good['ranges']:
        if x['category']=='framing':
            cases.append((x['path'],data[:x['start']]+b'\xff'*4+data[x['end']:]))
    for i in (0,4,8,12):
        cases.append((f'bad-header@{i}',data[:i]+b'\xff'*4+data[i+4:]))
    embedded=next(x for x in good['ranges'] if x['category']=='K-in-F256')
    k=embedded['start']+16
    cases.append(('noncanonical-embedded-K',data[:k]+b'\1'+data[k+1:]))
    # Reproducible additional truncation locations.
    rng=random.Random(0xC3)
    cases += [(f'random-truncate-{i}', data[:rng.randrange(len(data))]) for i in range(32)]
    for name,bad in cases:
        try:
            parse(bad,vk,outlen)
        except Invalid:
            continue
        raise Invalid(f'scenario accepted malformed proof: {name}')
    return dict(result='ANATOMY_SCENARIOS_PASS',rejected=len(cases),
                accepted=1,exact_slice_roundtrip=True,proof_sha256=good['sha256'])


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('proof',type=Path)
    p.add_argument('--vk',type=Path,required=True)
    p.add_argument('--public',type=Path,required=True)
    p.add_argument('--ranges',action='store_true',help='include every absolute byte range')
    p.add_argument('--self-test',action='store_true',help='run malformed-input scenarios')
    a=p.parse_args()
    try:
        data,vk=a.proof.read_bytes(),a.vk.read_bytes()
        public=json.loads(a.public.read_text())
        outlen=len(bytes.fromhex(public['output']))
        result=scenarios(data,vk,outlen) if a.self_test else parse(data,vk,outlen)
        if not a.ranges:
            result.pop('ranges',None)
        print(json.dumps(result,sort_keys=True,indent=2))
    except (Invalid,OSError,ValueError,KeyError,TypeError) as e:
        print(f'ANATOMY_REJECT: {e}',file=sys.stderr)
        return 2
    return 0


if __name__=='__main__':
    sys.exit(main())
