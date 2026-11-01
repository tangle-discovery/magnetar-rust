#!/usr/bin/env python3
"""Run independent CLI rejection controls on the integrated queue wire format."""
import argparse, copy, hashlib, json, pathlib, struct, subprocess

def word(b, i): return struct.unpack_from('<I', b, i)[0]
def u32(n): return struct.pack('<I',n)
def blob(b): return u32(len(b))+b
def read_blob(b,i):
    n=word(b,i);return b[i+4:i+4+n],i+4+n
def sections(b):
    out=[];i=16
    while i<len(b):
        x,i=read_blob(b,i);out.append(x)
    assert i==len(b) and len(out)==11
    return out
def queue_parse(b):
    assert b[:4]==b'VQD1'
    exact,i=read_blob(b,4);n=word(b,i);i+=4;out=[]
    for _ in range(n):
        code,count=struct.unpack_from('<II',b,i);i+=8;parts=[]
        for _ in range(count):
            part,i=read_blob(b,i);parts.append(part)
        out.append([code,parts])
    assert i==len(b)
    return exact,out
def queue_pack(exact,steps):
    return b'VQD1'+blob(exact)+u32(len(steps))+b''.join(u32(c)+u32(len(ps))+b''.join(blob(p)for p in ps)for c,ps in steps)
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--binary',type=pathlib.Path,required=True);ap.add_argument('--out',type=pathlib.Path,required=True);a=ap.parse_args()
    dest=a.out.resolve();proof=(dest/'proof.bin').read_bytes();parts=sections(proof)
    assert parts[9][:8]==b'SHVQ0001'
    shout,i=read_blob(parts[9],8);qb,i=read_blob(parts[9],i);assert i==len(parts[9])
    exact,steps=queue_parse(qb);observations=[]
    def run(name,newparts=None,public=None,cycles=4096,vk=None):
        target=dest/(name+'.bin')
        data=proof if newparts is None else proof[:16]+b''.join(blob(p)for p in newparts)
        target.write_bytes(data)
        cmd=[str(a.binary.resolve()),'--vk',str(vk or dest/'vk.bin'),'--cycles',str(cycles),'--proof',str(target),'--public',str(public or dest/'public.json')]
        r=subprocess.run(cmd,cwd=dest,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        (dest/(name+'.stderr')).write_bytes(r.stderr)
        observations.append({'name':name,'exit':r.returncode,'argv':cmd,'proof_sha256':hashlib.sha256(data).hexdigest(),'stderr':r.stderr.decode(errors='replace')})
        assert (r.returncode==0)==(name=='honest'),observations[-1]
        if name!='honest': target.unlink()
    def qcase(name,q):
        ps=parts.copy();ps[9]=b'SHVQ0001'+blob(shout)+blob(q);run(name,ps)
    run('honest')
    qcase('missing_consumer',queue_pack(exact,steps[:-1]))
    qcase('extra_consumer',queue_pack(exact,steps+[steps[-1]]))
    changed=copy.deepcopy(steps);changed[0],changed[1]=changed[1],changed[0];qcase('reordered_consumers',queue_pack(exact,changed))
    changed=copy.deepcopy(steps);changed[0][0]=11;qcase('direct_as_virtual_consumer',queue_pack(exact,changed))
    changed=copy.deepcopy(steps);p=bytearray(changed[-1][1][0]);p[-1]^=1;changed[-1][1][0]=bytes(p);qcase('terminal_high_limb_substitution',queue_pack(exact,changed))
    changed=copy.deepcopy(steps);p=bytearray(changed[-1][1][0]);p[-32]^=1;changed[-1][1][0]=bytes(p);qcase('terminal_low_limb_substitution',queue_pack(exact,changed))
    p=bytearray(exact);p[-1]^=1;qcase('exact_one_terminal_substitution',queue_pack(bytes(p),steps))
    qcase('queue_truncated',qb[:-1]);qcase('queue_trailing',qb+b'\0')
    p=bytearray(qb);p[0]^=1;qcase('queue_version',bytes(p))
    p=bytearray(qb);i=4+4+len(exact);p[i:i+4]=u32(0xffffffff);qcase('queue_count_bound',bytes(p))
    p=parts.copy();b=bytearray(p[10]);b[0]^=1;p[10]=bytes(b);run('online_root_substitution',p)
    p=parts.copy();b=bytearray(p[10]);b[-1]^=1;p[10]=bytes(b);run('joint_terminal_substitution',p)
    for label,key in [('input_substitution','input'),('output_substitution','output')]:
        d=json.loads((dest/'public.json').read_text());b=bytearray.fromhex(d[key]);b[0]^=1;d[key]=b.hex();f=dest/(label+'.json');f.write_text(json.dumps(d));run(label,public=f)
    run('requested_cycles_substitution',cycles=8192)
    vk=bytearray((dest/'vk.bin').read_bytes());vk[43]^=1;f=dest/'substituted-key.bin';f.write_bytes(vk);run('key_root_substitution',vk=f)
    result={'honest':1,'rejected':len(observations)-1,'queue_steps':len(steps),'proof_bytes':len(proof),'observations':observations,
            'scope':'native integrated uncommitted queue with direct G and one canonical joint PCS; not full NI/security theorem'}
    (dest/'rejections.json').write_text(json.dumps(result,indent=2)+'\n')
    print('NATIVE_VIRTUAL_QUEUE_REJECTIONS_PASS',len(observations)-1)
if __name__=='__main__':main()
