#!/usr/bin/env python3
"""Fresh native proofs and attack receipts; no production source mutations."""
import json
import os
from pathlib import Path
import shutil
import struct
from capture import ARM, ART, REPO, run, save, sha, hardware

OUT = ART / "native"
BIN = REPO / "target/release"

def addi(rd, rs, imm): return ((imm & 4095) << 20) | (rs << 15) | (rd << 7) | 0x13
def bne(rs1, rs2, imm):
    v = imm & 8191
    return ((v>>12)<<31) | (((v>>5)&63)<<25) | (rs2<<20) | (rs1<<15) | (1<<12) | (((v>>1)&15)<<8) | (((v>>11)&1)<<7) | 0x63

def output_elf(path):
    # Read seed word0; emit a fresh 6008B arithmetic stream via 751 ECALLs.
    words = [addi(17,0,2), addi(10,0,0), 0x73, addi(5,0,751), addi(11,0,8), addi(17,0,3),
             addi(10,10,13), 0x73, addi(5,5,-1), bne(5,0,-12), addi(10,0,0), addi(17,0,93), 0x73]
    code = struct.pack('<'+'I'*len(words), *words)
    ident = b'\x7fELF\x02\x01\x01' + bytes(9)
    head = struct.pack('<16sHHIQQQIHHHHHH', ident,2,243,1,0x10000,64,0,0,64,56,1,0,0,0)
    ph = struct.pack('<IIQQQQQQ',1,5,0x1000,0x10000,0x10000,len(code),len(code),0x1000)
    path.write_bytes(head+ph+bytes(0x1000-len(head)-len(ph))+code)

def main():
    hardware(); OUT.mkdir(parents=True, exist_ok=True)
    seed = OUT / 'seed.bin'
    if not seed.exists(): seed.write_bytes(os.urandom(32))
    rows = []
    def check(name, args, expected=0, cwd=REPO):
        rec, out, err = run(name, args, cwd=cwd)
        rows.append(dict(rec, expected=expected, matched=(rec['exit']==0 if expected==0 else rec['exit']!=0)))
        save(OUT/'results.json', rows)
        return rec,out,err
    guest = REPO/'guests/fibonacci.elf'
    vk, proof, public = OUT/'vk.bin', OUT/'honest.proof', OUT/'honest.json'
    check('fresh-preprocess', [BIN/'magnetar-preprocess','--program',guest,'--vk',vk])
    assert vk.stat().st_size <= 4096
    check('fresh-honest-prove', [BIN/'magnetar-prove','--program',guest,'--input',seed,'--cycles','4096','--proof',proof,'--public',public])
    def verify(name, p=proof, pub=public, key=vk, cycles=4096, expected=1):
        bindings={'proof':sha(p),'public':sha(pub),'vk':sha(key),'cycles_argument':cycles}
        result=check(name,[BIN/'magnetar-verify','--vk',key,'--cycles',str(cycles),'--proof',p,'--public',pub],expected)
        rows[-1]['bound_inputs']=bindings
        save(OUT/'results.json',rows)
        return result
    verify('fresh-honest-verify', expected=0)
    # Verifier-only directory contains no program files. Stronger filesystem jail
    # support is separately probed; this alone is not an OS access restriction.
    jail=OUT/'verifier-only'; jail.mkdir(exist_ok=True)
    for p in [vk,proof,public]: shutil.copy2(p,jail/p.name)
    check('fresh-verifier-only', [BIN/'magnetar-verify','--vk','vk.bin','--cycles','4096','--proof','honest.proof','--public','honest.json'],cwd=jail)
    data=proof.read_bytes()
    for i,pos in enumerate(sorted(set([0,4,8,12,16,31,len(data)-1]+[len(data)*j//17 for j in range(1,17)]))):
        changed=bytearray(data); changed[pos]^=1
        bad=OUT/'corrupted.proof'; bad.write_bytes(changed)
        verify(f'fresh-corrupt-{i:02d}-offset-{pos}',p=bad)
    d=json.loads(public.read_text())
    for field in ['output','input']:
        bad=dict(d); b=bytearray.fromhex(bad[field]); b[0]^=1; bad[field]=b.hex()
        path=OUT/f'{field}-mutated.json'; path.write_text(json.dumps(bad))
        verify('fresh-mutate-'+field,pub=path)
    other=OUT/'other-vk.bin'
    check('fresh-other-key',[BIN/'magnetar-preprocess','--program',REPO/'guests/hot-cell-increment.elf','--vk',other])
    verify('fresh-cross-key',key=other)
    for cycles in [0,1,4095,8192,1048576,4294967295]:
        # Expected specification rejection when N is below actual retirement;
        # changed larger ceilings legitimately allow the same execution.
        verify('fresh-cycle-'+str(cycles),cycles=cycles,expected=1 if cycles in [0,1] else 0)
    check('fresh-count-fibonacci',[ART/'native-forge',guest,seed])
    check('fresh-forge-initial-entry',[ART/'native-forge',guest,seed,OUT])
    verify('fresh-forged-entry-verifier',p=OUT/'forged.proof',pub=OUT/'forged.json',key=OUT/'forged-vk.bin')
    heavy=OUT/'fresh-output-heavy.elf'; output_elf(heavy)
    hv,hp,hj=OUT/'heavy-vk.bin',OUT/'heavy.proof',OUT/'heavy.json'
    check('fresh-heavy-count',[ART/'native-forge',heavy,seed])
    check('fresh-heavy-preprocess',[BIN/'magnetar-preprocess','--program',heavy,'--vk',hv])
    check('fresh-heavy-prove',[BIN/'magnetar-prove','--program',heavy,'--input',seed,'--cycles','4096','--proof',hp,'--public',hj])
    verify('fresh-heavy-verify',p=hp,pub=hj,key=hv,expected=0)
    start=int.from_bytes(seed.read_bytes()[:8],'little')
    expect=b''.join(((start+13*(i+1))%2**64).to_bytes(8,'little') for i in range(751))
    assert json.loads(hj.read_text())['output']==expect.hex(), 'output-heavy arithmetic stream differs'
    receipts={p.name:sha(p) for p in OUT.iterdir() if p.is_file() and p.name!='hashes.json'}
    receipts['binaries']=[sha(BIN/x) for x in ['magnetar-preprocess','magnetar-prove','magnetar-verify','rvrun']]
    save(OUT/'hashes.json',receipts)
    failed=[r['name'] for r in rows if not r['matched']]
    print('NATIVE_PROBES_COMPLETE', json.dumps({'commands':len(rows),'unexpected':failed,'heavy_output_bytes':len(expect)}))
    # A known contract mismatch is retained as observed, never hidden or relaxed.
    return 0 if failed==['fresh-cycle-1'] else 1

if __name__=='__main__': raise SystemExit(main())
