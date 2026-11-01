#!/usr/bin/env python3
"""Mutate EACH native owner terminal occurrence, canonicalizing its transport.

No proof is reproved. In particular, repeated SHS1 dictionary references are
expanded before changing ONE occurrence, then reencoded canonically. This
tests the actual terminal checks, rather than merely a noncanonical encoding.
"""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import time
from execute_native import owner_final_offsets, sections, sha

if not __debug__:
    raise SystemExit('assertions required; refuse python -O')


def u32(n):
    return struct.pack('<I', n)


def decode(raw):
    assert raw[:4] == b'SHS1'
    pos, records = 4, []
    for _ in range(2):
        start = pos
        nr, = struct.unpack_from('<I',raw,pos); pos += 4
        for _ in range(nr):
            nc, = struct.unpack_from('<I',raw,pos); pos += 4 + 32*nc
        rounds = raw[start:pos]
        nf, = struct.unpack_from('<I',raw,pos); pos += 4
        refs = struct.unpack_from('<'+'H'*nf,raw,pos); pos += 2*nf
        records.append((rounds,refs))
    nd, = struct.unpack_from('<I',raw,pos); pos += 4
    assert pos+nd*32 == len(raw)
    dictionary = [raw[i:i+32] for i in range(pos,len(raw),32)]
    return [(rounds,[dictionary[r] for r in refs]) for rounds,refs in records]


def encode(records):
    result, dictionary = bytearray(b'SHS1'), []
    for rounds, finals in records:
        result.extend(rounds); result.extend(u32(len(finals)))
        for value in finals:
            if value not in dictionary:
                dictionary.append(value)
            result.extend(struct.pack('<H',dictionary.index(value)))
    result.extend(u32(len(dictionary))); result.extend(b''.join(dictionary))
    return bytes(result)


def native_variants(raw):
    row=sections(raw)[9]
    for family,i,pos in owner_final_offsets(raw,row):
        for limb in [0,16]:
            changed=bytearray(raw); changed[pos+limb] ^= 1
            yield f'{family}-{i}-limb{limb}',bytes(changed)
    start,end=row['offset'],row['offset']+row['bytes']
    owner=raw[start:end]
    index_n,=struct.unpack_from('<I',owner,4)
    folded_n_pos=8+index_n
    folded_n,=struct.unpack_from('<I',owner,folded_n_pos)
    folded=owner[folded_n_pos+4:]
    assert len(folded)==folded_n and folded[:4]==b'SHF1'
    core_n,=struct.unpack_from('<I',folded,4)
    core=folded[8:8+core_n]
    records=decode(core)
    assert encode(records)==core
    for part,(_,finals) in enumerate(records):
        for ordinal in range(len(finals)):
            for limb in [0,16]:
                changed=[(r,list(f)) for r,f in records]
                value=bytearray(changed[part][1][ordinal]); value[limb] ^= 1
                changed[part][1][ordinal]=bytes(value)
                new_core=encode(changed)
                new_folded=b'SHF1'+u32(len(new_core))+new_core+folded[8+core_n:]
                new_owner=owner[:folded_n_pos]+u32(len(new_folded))+new_folded
                new_raw=raw[:start-4]+u32(len(new_owner))+new_owner+raw[end:]
                sections(new_raw)
                yield f'core{part}-{ordinal}-limb{limb}',new_raw


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--native',type=Path,required=True)
    ap.add_argument('--verifier',type=Path,required=True)
    args=ap.parse_args()
    native=args.native.resolve(); verifier=args.verifier.resolve()
    raw=(native/'proof.bin').read_bytes()
    receipt=json.loads((native/'receipt.json').read_text())
    assert receipt['status']=='SHOUT_DISPOSABLE_NATIVE_PASS' and receipt['proof_sha256']==sha(raw)
    cycles=next(c['argv'][c['argv'].index('--cycles')+1] for c in receipt['commands'] if c['label']=='honest')
    target=native/'final-replay'; target.mkdir(exist_ok=False)
    argv=[str(verifier),'--vk',str(native/'vk.bin'),'--proof',str(target/'changed.bin'),
        '--public',str(native/'public.json'),'--cycles',cycles]
    outcomes=[]; started=time.monotonic()
    for label,changed in native_variants(raw):
        (target/'changed.bin').write_bytes(changed)
        run=subprocess.run(argv,cwd=target,capture_output=True)
        (target/(label+'.stderr')).write_bytes(run.stderr)
        outcomes.append(dict(label=label,exit=run.returncode,proof_sha256=sha(changed),
            stderr_sha256=sha(run.stderr)))
        if run.returncode==0:
            (target/'failed.json').write_text(json.dumps(outcomes,indent=2))
            raise RuntimeError('terminal mutation accepted: '+label)
    # Calibration: every rejected mutation is followed by the untouched honest
    # proof under exactly the same verifier/key/public/request/prefix.
    argv[argv.index('--proof')+1]=str(native/'proof.bin')
    honest=subprocess.run(argv,cwd=target,capture_output=True)
    assert honest.returncode==0
    result=dict(status='ALL_NATIVE_OWNER_FINAL_OCCURRENCES_REJECT',
        proof_sha256=sha(raw), verifier_sha256=sha(verifier.read_bytes()),
        script_sha256=sha(Path(__file__).read_bytes()), mutations=len(outcomes),
        elapsed_s=time.monotonic()-started, honest_exit=honest.returncode,outcomes=outcomes)
    (target/'certificate.json').write_text(json.dumps(result,indent=2)+'\n')
    print('ALL_NATIVE_OWNER_FINAL_OCCURRENCES_REJECT',len(outcomes),'HONEST_ACCEPT')


if __name__=='__main__':
    main()
