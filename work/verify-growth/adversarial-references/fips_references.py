#!/usr/bin/env python3
"""NIST SHA-256 KATs and external OpenSSL/XKCP byte-exact guest comparisons."""
import ctypes
import hashlib
import json
import re
from capture import ART, ARM, REPO, run, save, sha
from qemu_abi import execute

def main():
    folder=ART/'fips'; folder.mkdir(exist_ok=True)
    text=(ART/'SHA256ShortMsg.rsp').read_text()
    vectors=[(int(n),bytes.fromhex(msg),bytes.fromhex(md)) for n,msg,md in
             re.findall(r'Len = (\d+)\s+Msg = ([0-9a-f]+)\s+MD = ([0-9a-f]+)',text,re.I)]
    kat=[]
    for n,msg,expected in vectors:
        msg=msg[:n//8]
        r,out,_=run('nist-sha256-kat-'+str(n),['openssl','dgst','-sha256','-binary'],stdin=msg)
        kat.append({'bits':n,'input_hex':msg.hex(),'expected_hex':expected.hex(),'actual_hex':out.hex(),
                    'equal':r['exit']==0 and out==expected})
    assert all(v['equal'] for v in kat)
    save(folder/'nist-openssl-kats.json',kat)
    # NIST256-bit SHA256ShortMsg is directly expressible by the delivered seed ABI.
    seed=next(msg for n,msg,md in vectors if n==256)
    expected=next(md for n,msg,md in vectors if n==256)
    actual,r=execute(REPO/'guests/sha256.elf',seed,folder/'sha256-nist256-qemu.json')
    rows=[{'guest':'sha256','vector':'NIST CAVP SHA256ShortMsg Len256','seed_hex':seed.hex(),
           'expected':expected.hex(),'actual':actual.hex(),'equal':actual==expected}]
    # Calibrate the independently maintained C permutation on the Keccak-team
    # all-zero KAT and on NIST's SHA3-256 empty-message expected digest.
    libpath=ARM/'tools/libxkcp-reference.so'; lib=ctypes.CDLL(str(libpath))
    perm=lib.KeccakF1600_StatePermute; perm.argtypes=[ctypes.c_void_p]
    digest=lib.FIPS202_SHA3_256; digest.argtypes=[ctypes.c_void_p,ctypes.c_uint,ctypes.c_void_p]
    out=ctypes.create_string_buffer(32); digest(b'',0,out)
    # Read the actual NIST PDF extraction (page37), not a typed answer.
    nist_text=(ART/'SHA3-256_Msg0.txt').read_text()
    digest_text=nist_text.split('Hash val is')[-1]
    sha3empty=bytes.fromhex(' '.join(re.findall(r'\b[0-9A-F]{2}\b',digest_text))).hex()
    assert len(sha3empty)==64
    assert out.raw.hex()==sha3empty
    # NIST also prints the full permutation state on page37. Its input is
    # SHA3's padded empty block (06 at byte0,80 at byte135), not an all-zero
    # raw state. Calibrate all200 output bytes of the external permutation.
    nist_full_text=nist_text.rsplit('After Permutation',1)[1].split('State (as lanes')[0]
    nist_full=bytes.fromhex(' '.join(re.findall(r'\b[0-9A-F]{2}\b',nist_full_text)))
    assert len(nist_full)==200
    padded=bytearray(200); padded[0]=6; padded[135]=128
    calibrated=ctypes.create_string_buffer(bytes(padded),200); perm(calibrated)
    assert calibrated.raw==nist_full
    zero_kat=bytes.fromhex((ART/'KeccakF-1600-IntermediateValues.txt').read_text().split('State after permutation:\n')[1].split('\n')[0])
    state=ctypes.create_string_buffer(bytes(200),200); perm(state)
    assert state.raw==zero_kat
    seeds=[('nist256',seed),('zero',bytes(32)),('fresh',(ART/'native/seed.bin').read_bytes())]
    # All four Merkle branch orientations are exercised, with only low seed bits changed.
    seeds += [(f'branch-{i}',bytes([(seed[0]&252)|i])+seed[1:]) for i in range(4)]
    for label,seed in seeds:
        calls=[]
        def sha256_external(data):
            r,out,_=run(f'fips-merkle-{label}-hash{len(calls)}',['openssl','dgst','-sha256','-binary'],stdin=data)
            assert r['exit']==0
            calls.append({'input_hex':data.hex(),'output_hex':out.hex()})
            return out
        h=sha256_external(seed)
        for i in range(2):
            sibling=sha256_external(seed+bytes([i]))
            h=sha256_external(sibling+h if (seed[0]>>i)&1 else h+sibling)
        actual,r=execute(REPO/'guests/sha256-merkle-path.elf',seed,folder/f'merkle-{label}-qemu.json')
        rows.append({'guest':'sha256-merkle-path','seed_label':label,'seed_hex':seed.hex(),
                    'reference':'OpenSSL SHA256, calibrated on all65 NIST short-message vectors',
                    'sha256_calls':calls,'expected':h.hex(),'actual':actual.hex(),'equal':actual==h})
        state=ctypes.create_string_buffer(seed+bytes(168),200); perm(state); expected=state.raw
        actual,r=execute(REPO/'guests/keccak-f1600.elf',seed,folder/f'keccak-{label}-qemu.json')
        rows.append({'guest':'keccak-f1600','seed_label':label,'seed_hex':seed.hex(),
                    'reference':'XKCP C raw Keccak-f1600, zero-state KAT + NIST SHA3-empty calibration',
                    'expected':expected.hex(),'actual':actual.hex(),'equal':actual==expected})
        save(folder/'guest-comparisons.json',rows)
    save(folder/'instrument-calibration.json',{'xkcp_source':sha(ART/'XKCP-Keccak-readable-and-compact.c'),
         'xkcp_library':sha(libpath),'nist_sha256_vectors':sha(ART/'SHA256ShortMsg.rsp'),
         'keccak_team_zero_kat':sha(ART/'KeccakF-1600-IntermediateValues.txt'),
         'nist_sha3_empty_expected':sha3empty,'nist_sha3_empty_actual':out.raw.hex(),
         'nist_pdf':sha(ARM/'tools/SHA3-256_Msg0.pdf'),'nist_pdf_page':37,
         'nist_raw_permutation_input':bytes(padded).hex(),'nist_raw_permutation_output':nist_full.hex(),
         'nist_raw_permutation_external_equal':True,
         'sha256_kats':len(kat),'raw_keccak_zero_equal':True,
         'caveat':'NIST SHA3 padded 200B state cannot be supplied by 32B raw-permutation guest ABI; direct NIST raw-state guest vector remains UNKNOWN. No SHA3-padding substitution claimed.'})
    assert all(r['equal'] for r in rows)
    print(f'FIPS_REFERENCES SHA256_NIST={len(kat)}/{len(kat)} GUEST_OUTPUTS={len(rows)}/{len(rows)} MATCH; raw NIST state limitation explicit')

if __name__=='__main__': main()
