#!/usr/bin/env python3
"""Current native decoder and verifier must reject stale inner tags and framing."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import account as a


def main():
    mode=sys.argv[1] if len(sys.argv)>1 else 'current-small'
    folder=a.BASE/mode
    receipt=json.loads((folder/'receipt.json').read_text())
    report=a.account(folder/'receipt.json')
    data=(folder/'proof.bin').read_bytes()
    rows=[]
    with tempfile.TemporaryDirectory(dir=a.BASE) as tmp:
        temp=Path(tmp)
        def check(label, payload, cycles=None):
            path=temp/'proof.bin'; path.write_bytes(payload)
            argv=[str(a.BASE/'decode'),str(path),str(folder/'vk.bin'),str(folder/'public.json')]
            decoder=subprocess.run(argv,capture_output=True,text=True)
            verify=[str(a.ROOT/'target/release/magnetar-verify'),'--vk',str(folder/'vk.bin'),'--cycles',str(cycles or receipt['requested_cycles']),'--proof',str(path),'--public',str(folder/'public.json')]
            native=subprocess.run(verify,cwd=temp,capture_output=True,text=True)
            # A different CLI budget leaves a valid embedded statement for the decoder.
            expect_decoder=cycles is not None
            assert (decoder.returncode==0)==expect_decoder,(label,decoder.returncode,decoder.stderr)
            assert native.returncode!=0,(label,native.stdout,native.stderr)
            rows.append({'control':label,'proof_sha256':hashlib.sha256(payload).hexdigest(),
                         'decoder_exit':decoder.returncode,'verifier_exit':native.returncode,'decoder_expected_accept':expect_decoder,
                         'decoder_stderr':decoder.stderr,'verifier_stderr':native.stderr})
        def set32(offset,value):
            b=bytearray(data); struct.pack_into('<I',b,offset,value); return bytes(b)
        for leaf in report['leaves']:
            if leaf['label'].endswith('F256_codec_version'):
                for version in [0,1,3]: check('unsupported tag '+leaf['label']+'='+str(version),set32(leaf['start'],version))
        sections={s['name']:s for s in report['sections']}
        shout=sections['Shout']['start']
        for count in [0,1,3]:check('Shout sumcheck count '+str(count),set32(shout,count))
        for label,off,value in [('budget-zero',20,0),('budget-below-retired',20,report['retired']-1),
                                ('budget-above-maximum',20,(1<<24)+1),('budget-payload-size',16,8)]:
            check(label,set32(off,value))
        check('legacy omitted budget section',data[:16]+data[24:])
        check('changed embedded valid budget',set32(20,receipt['requested_cycles']-1))
        check('different CLI requested budget',data,receipt['requested_cycles']-1)
        for s in report['sections']:
            check('section-length '+s['name'],set32(s['length_offset'],s['bytes']+1))
    result={'proof_sha256':report['proof_sha256'],'count':len(rows),'records':rows,'verdict':'CURRENT_FORMAT_CONTROLS_PASS',
            'native_decoder_sha256':a.digest(a.BASE/'decode')['sha256'],'native_verifier_sha256':a.digest(a.ROOT/'target/release/magnetar-verify')['sha256']}
    (folder/'format-controls.json').write_text(json.dumps(result,indent=2)+'\n')
    print('CURRENT_FORMAT_CONTROLS_PASS',len(rows),'cases')


if __name__=='__main__':main()
