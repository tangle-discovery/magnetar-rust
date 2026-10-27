#!/usr/bin/env python3
"""Standalone byte checks: published parser + exact embedded proof inputs."""
import base64
import hashlib
import json
import lzma
from pathlib import Path
import struct
import sys


def fenced(path,language):
    return Path(path).read_text().split('```'+language+'\n',1)[1].rsplit('```',1)[0]


def main():
    ns={'__name__':'portable_byte_parser'}
    exec(compile(fenced(sys.argv[2],'python'),sys.argv[2],'exec'),ns)
    manifest=json.loads(fenced(sys.argv[3],'json'))
    parent=Path(sys.argv[3]).parent
    encoded=''.join(fenced(parent/name,'text').strip() for name in manifest['parts'])
    if hashlib.sha256(encoded.encode()).hexdigest()!=manifest['encoded_sha256']:
        raise RuntimeError('artifact packet digest mismatch')
    packet=lzma.decompress(base64.b85decode(encoded))
    meta_len=struct.unpack_from('<I',packet)[0]
    inputs=json.loads(packet[4:4+meta_len])
    offset=4+meta_len
    for name in ('native','calibration','scale'):
        length=struct.unpack_from('<I',packet,offset)[0]
        offset+=4
        inputs[name]['proof_raw']=packet[offset:offset+length]
        offset+=length
    if offset!=len(packet):
        raise RuntimeError('artifact packet length mismatch')
    expected={
        'native':(956804,2269,'e8bdb05c917c1c1ecd7d95ff4f176ad9c8ac104098da516302766aff6d5aa96a'),
        'calibration':(661912,1690,'46f3754b18f3b10f7406ae9fee3789bbfbc65f25c26df134b68cd8edabc93d53'),
        'scale':(958808,2226,'7eb043514b6f33c43a4637e7be142ebf758b896df18bacc0eceb492c8cd8cc37')}
    ledgers={}
    rejected=0
    for name,(size,cases,digest) in expected.items():
        v=inputs[name]
        proof=v['proof_raw']
        vk=base64.b64decode(v['vk_base64'],validate=True)
        if hashlib.sha256(proof).hexdigest()!=digest:
            raise RuntimeError(name+': proof digest mismatch')
        if v['seed_hex']!=v['public']['input'] or vk[11:43].hex()!=v['public']['program']:
            raise RuntimeError(name+': public data binding mismatch')
        n=len(bytes.fromhex(v['public']['output']))
        ledger=ns['parse'](proof,vk,n)
        if ledger['categorized_bytes']!=size or ledger['serialized_bytes']!=size:
            raise RuntimeError(name+': byte coverage mismatch')
        sc=ns['scenarios'](proof,vk,n)
        if sc['rejected']!=cases:
            raise RuntimeError(name+': scenario count mismatch')
        rejected+=sc['rejected']
        ledgers[name]=ledger
    for name in ('native','scale'):
        if ledgers[name]['sections'][-1]['bytes']!=595112:
            raise RuntimeError(name+': Mosaic count mismatch')
    old=ledgers['native']['sections']
    new=ledgers['scale']['sections']
    for a,b in zip(old,new):
        if b['bytes']-a['bytes']!=(2004 if a['name']=='Tape' else 0):
            raise RuntimeError('unexpected section size difference')
    print(f'ANATOMY_PORTABLE_PASS native=956804 calibration=661912 scale=958808 mosaic=595112 malformed={rejected}')


if __name__=='__main__':
    main()
