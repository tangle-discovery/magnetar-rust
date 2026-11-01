#!/usr/bin/env python3
"""Losslessly archive fixed tables for transport; guest still loads the raw table.

MXD1 | raw byte length(u64LE) | raw SHA256(32B) | zlib(u64LE XOR deltas).
No runtime guest compression, changed hash, or seeded data is involved.
"""
import argparse,hashlib,pathlib,struct,zlib

def pack(raw):
    if len(raw)%8:raise ValueError('table byte length is not a multiple of8')
    previous=0;delta=bytearray()
    for (value,) in struct.iter_unpack('<Q',raw):
        delta+=struct.pack('<Q',value^previous);previous=value
    return b'MXD1'+struct.pack('<Q',len(raw))+hashlib.sha256(raw).digest()+zlib.compress(delta,9)

def unpack(blob):
    if len(blob)<44 or blob[:4]!=b'MXD1':raise ValueError('bad table archive header')
    size=struct.unpack_from('<Q',blob,4)[0];delta=zlib.decompress(blob[44:])
    if len(delta)!=size or size%8:raise ValueError('bad table archive length')
    value=0;raw=bytearray()
    for (d,) in struct.iter_unpack('<Q',delta):
        value^=d;raw+=struct.pack('<Q',value)
    if hashlib.sha256(raw).digest()!=blob[12:44]:raise ValueError('table archive checksum mismatch')
    return raw

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('mode',choices=['pack','unpack']);p.add_argument('source',type=pathlib.Path);p.add_argument('dest',type=pathlib.Path);a=p.parse_args()
    data=a.source.read_bytes();out=pack(data) if a.mode=='pack' else unpack(data)
    a.dest.write_bytes(out);print('TABLE_ARCHIVE_'+a.mode.upper()+'_PASS bytes='+str(len(out)))
if __name__=='__main__':main()
