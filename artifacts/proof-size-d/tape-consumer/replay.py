#!/usr/bin/env python3
"""Source-replayable VM/event contract diagnostic. No crypto acceptance claim."""
import argparse, copy, hashlib, json, os, platform, shutil, struct, subprocess, time
from pathlib import Path

BASE=Path(__file__).resolve().parent
ROOT=BASE.parents[2]
SEED=bytes(range(32))
def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def run(argv,**kw): return subprocess.run([str(x) for x in argv],text=True,check=True,capture_output=True,**kw)
def ireg(rd,rs,imm): return ((imm&4095)<<20)|(rs<<15)|(rd<<7)|0x13
def elf(words):
    code=b''.join(struct.pack('<I',x) for x in words)
    h=bytearray(120);h[:16]=b'\x7fELF\x02\x01\x01'+bytes(9)
    struct.pack_into('<HHIQQQIHHHHHH',h,16,2,243,1,0x10000,64,0,0,64,56,1,0,0,0)
    struct.pack_into('<IIQQQQQQ',h,64,1,5,120,0x10000,0x10000,len(code),len(code),4)
    return bytes(h)+code
def edge_elf(fault=None):
    w=[]
    def setr(rd,v): w.append(ireg(rd,0,v))
    def call(kind):setr(17,kind);w.append(0x73)
    call(1)
    # Repeated/backward offsets and values outside the 32-byte input, including u64::MAX.
    for off in [0,24,31,32,33,-1,8,0]:setr(10,off);call(2)
    if fault=='len0':setr(10,42);setr(11,0);call(3)
    elif fault=='len9':setr(10,42);setr(11,9);call(3)
    elif fault=='kind':call(4)
    else:
        for n in range(1,9):setr(10,0x12+n);setr(11,n);call(3)
    setr(10,1 if fault=='exit' else 0);call(93)
    return elf(w)

def bits(bs):return [(v>>b)&1 for v in bs for b in range(8)]
def consume(execution,events,public_input,public_output,final_counter):
    """Reference relation; execution is a trusted *diagnostic* VM anchor here.
    Production must authenticate its full execution anchor through W/G/consumers.
    """
    def need(q,why):
        if not q: raise ValueError(why)
    need(len(public_input)==32 and len(public_output)<=2**20,'public lengths')
    need(type(final_counter)==int and 0<=final_counter<=2**20,'counter range')
    position=0; counter=0; exited=False
    for r in execution:
        need(not exited,'post-halt execution event')
        k=r['a7'];need(k in [1,2,3,93] and k==r['ecall_kind'],'flags/CPU decode')
        need(r['out_before']==counter,'execution prefix link')
        if k==1:need(r['after_a0']==32 and r['tape_len']==0,'input length')
        elif k==93:
            need(r['a0']==0 and r['halted_after'],'successful exit');exited=True
        else:
            need(position<len(events),'missing event');v=events[position];position+=1
            for flag in ['read','write','active']:
                need(type(v[flag])==int and v[flag] in [0,1],'flag Booleanity')
            need(v['active']==1 and v['read']==int(k==2) and v['write']==int(k==3),'direction/flags')
            need(v['row']==r['row'],'execution order')
            need(v['counter_before']==counter,'event prefix link')
            if k==2:
                offset=r['a0'];length=8
                expected=[public_input[offset+j] if offset<32 and j<32-offset else 0 for j in range(8)]
                need(r['after_a0']==int.from_bytes(bytes(expected),'little'),'input result')
            else:
                length=r['a1'];need(1<=length<=8,'output length range')
                offset=counter;need(counter+length<=len(public_output),'output bounds')
                expected=list(r['a0'].to_bytes(8,'little')[:length])+[0]*(8-length)
                need(public_output[counter:counter+length]==bytes(expected[:length]),'output public table')
                need(r['tape_len']==length and r['tape_val']==int.from_bytes(bytes(expected),'little'),'execution tape binding')
                counter+=length
            need(v['offset']==offset and v['length']==length,'offset/length')
            need(len(v['bytes'])==8 and all(type(x)==int and 0<=x<256 for x in v['bytes']),'byte range')
            need(len(v['bits'])==64 and all(type(x)==int and x in [0,1] for x in v['bits']),'byte Booleanity')
            need(v['bits']==bits(v['bytes']),'bit packing')
            need(v['bytes']==expected,'event bytes/public table')
            need(v['counter_after']==counter,'event counter update')
        need(r['out_after']==counter,'execution counter update')
        if k!=3:need(r['tape_len']==0 and r['tape_val']==0,'inactive tape zero')
    need(exited and position==len(events),'end condition/extra event')
    need(counter==len(public_output)==final_counter,'final counter/length')
    return True

def produce(rows):
    events=[]
    for r in rows:
        if r['a7'] not in [2,3]:continue
        rd=r['a7']==2
        bs=list((r['after_a0'] if rd else r['tape_val']).to_bytes(8,'little'))
        events.append(dict(row=r['row'],read=int(rd),write=int(not rd),active=1,
          offset=r['a0'] if rd else r['out_before'],length=8 if rd else r['a1'],bytes=bs,bits=bits(bs),
          counter_before=r['out_before'],counter_after=r['out_after']))
    return events

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--rustc',default=shutil.which('rustc') or '/opt/cache/cargo/bin/rustc');a=ap.parse_args()
    native=BASE/'native';native.mkdir(exist_ok=True)
    cmds=[[a.rustc,'--edition=2021','--crate-name','mvm','--crate-type','rlib','-C','opt-level=3',str(ROOT/'crates/mvm/src/lib.rs'),'-o',str(native/'libmvm.rlib')],
      [a.rustc,'--edition=2021','-C','opt-level=3',str(BASE/'vm_events.rs'),'--extern','mvm='+str(native/'libmvm.rlib'),'-o',str(native/'vm_events')]]
    for c in cmds:run(c)
    names=['fibonacci','hot-cell-increment','stream-copy','pointer-chase','binary-search','radix-sort-u64','lz4-decode','varint-decode','sha256','keccak-f1600','sha256-merkle-path','erc20-transfer','erc20-transfer-from','erc20-mixed-block','evm-erc20-transfer']
    cases=[(n,ROOT/'guests'/f'{n}.elf') for n in names]
    for n in [None,'len0','len9','kind','exit']:
        p=BASE/('edge-'+str(n)+'.elf');p.write_bytes(edge_elf(n));cases.append(('edge-'+str(n),p))
    receipts=[];controls=[];total_events=0;honest=0;faults=0;raw=[]
    started=time.time()
    for name,p in cases:
        cmd=[str(native/'vm_events'),str(p),SEED.hex()];result=run(cmd);cmds.append(cmd)
        data=[json.loads(s) for s in result.stdout.splitlines()];end=data[-1]
        if end['type']=='fault':
            assert name in ['edge-len0','edge-len9','edge-kind','edge-exit'];faults+=1
            receipts.append(dict(name=name,elf_sha256=sha(p),fault=end));continue
        rows=data[:-1];out=bytes.fromhex(end['output_hex']);ev=produce(rows)
        consume(rows,ev,SEED,out,len(out));honest+=1;total_events+=len(ev)
        raw.append(dict(name=name,execution=rows,events=ev,public_input_hex=SEED.hex(),public_output_hex=out.hex(),final_counter=len(out),end=end))
        receipts.append(dict(name=name,elf_sha256=sha(p),retired=end['retired'],virtual_rows=end['virtual_rows'],ecalls=len(rows),events=len(ev),reads=sum(x['read'] for x in ev),writes=sum(x['write'] for x in ev),input_valid_lanes=sum(min(8,32-x['offset']) if x['offset']<32 else 0 for x in ev if x['read']),output_bytes=len(out)))
        changes={}
        if ev:
            changes['missing']=lambda v:v.pop(0)
            changes['duplicate']=lambda v:v.insert(0,copy.deepcopy(v[0]))
            changes['changed_byte']=lambda v:v[0]['bytes'].__setitem__(0,v[0]['bytes'][0]^1)
            def cb(v):v[0]['bytes'][0]^=1;v[0]['bits']=bits(v[0]['bytes'])
            changes['changed_byte_packing_consistent']=cb
            def cd(v):v[0]['read']^=1;v[0]['write']^=1
            changes['changed_direction']=cd
            changes['changed_length']=lambda v:v[0].__setitem__('length',v[0]['length']+1)
            changes['changed_offset']=lambda v:v[0].__setitem__('offset',v[0]['offset']+1)
            changes['nonboolean_flag']=lambda v:v[0].__setitem__('active',2)
            changes['nonboolean_byte_bit']=lambda v:v[0]['bits'].__setitem__(0,2)
            changes['byte_range']=lambda v:v[0]['bytes'].__setitem__(0,256)
            changes['forged_prefix_counter']=lambda v:v[0].__setitem__('counter_before',1)
            changes['extra_posthalt']=lambda v:v.append(dict(copy.deepcopy(v[0]),row=end['virtual_rows']))
        if len(ev)>1:
            def reorder(v):v[0],v[1]=v[1],v[0]
            changes['reordered']=reorder
        for kind,change in changes.items():
            v=copy.deepcopy(ev);change(v)
            try:consume(rows,v,SEED,out,len(out))
            except ValueError as error:controls.append(dict(name=name,control=kind,rejected_by=str(error)))
            else:raise AssertionError((name,kind,'accepted malformed event'))
        for kind,newout,final in [('forged_final_counter',out,len(out)+1),('changed_public_length',out+b'\x00',len(out)+1)]:
            try:consume(rows,ev,SEED,newout,final)
            except ValueError as error:controls.append(dict(name=name,control=kind,rejected_by=str(error)))
            else:raise AssertionError((name,kind,'accepted malformed end'))
    streams=BASE/'streams';streams.mkdir(exist_ok=True)
    for stream in raw:
        (streams/(stream['name']+'.json')).write_text(json.dumps(stream,separators=(',',':'))+'\n')
    (BASE/'controls.json').write_text(json.dumps(controls,indent=2)+'\n')
    source={str(p.relative_to(ROOT)):sha(p) for p in (ROOT/'crates/mvm/src').glob('*.rs')}
    source.update({str(p.relative_to(ROOT)):sha(p) for p in [BASE/'vm_events.rs',BASE/'replay.py']})
    try:commit=run(['git','-C',ROOT,'rev-parse','HEAD']).stdout.strip()
    except subprocess.CalledProcessError:commit='materialized immutable source; see source_sha256'
    receipt=dict(kind='evidence',scope='actual production VM + independent host relation; DESIGN reduction, no proof generated',source_commit=commit,source_sha256=source,compiler=run([a.rustc,'-vV']).stdout,binary_sha256=sha(native/'vm_events'),seed_hex=SEED.hex(),argv=cmds,hardware=dict(platform=platform.platform(),cpu=run(['lscpu']).stdout,cpu_quota=Path('/sys/fs/cgroup/cpu.max').read_text()),cases=receipts,honest=honest,malformed_rejected=len(controls),vm_faults=faults,event_count=total_events,elapsed_seconds=time.time()-started,prior_terminal_target='442edfac066b3a0321770fbd220f60770e9b51fd',prior_terminal_rerun=False,security_established_bits=0,security_target_bits=120)
    (BASE/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print(f'CONSUMER DIAGNOSTIC PASS honest={honest} malformed_rejected={len(controls)} vm_faults={faults} events={total_events}; production_authentication=UNPROVEN')
if __name__=='__main__':main()
