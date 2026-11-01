#!/usr/bin/env python3
"""Preserve every lifted claim and the three packed reduction statements."""
import argparse,collections,json,pathlib
ap=argparse.ArgumentParser();ap.add_argument('directory',type=pathlib.Path);a=ap.parse_args();d=a.directory
lifted=[];reduced=[]
for line in (d/'native-after/prove.stderr').read_text().splitlines():
    if not line.startswith(('PCS_CLAIM ','PCS_REDUCED ')):continue
    tag,*tokens=line.split();row=dict(t.split('=',1) for t in tokens)
    if tag=='PCS_CLAIM':
        for k in ['oracle','index','component','code','local_vars','lifted_vars']:row[k]=int(row[k])
        assert len(bytes.fromhex(row['point']))==32*row['lifted_vars']
        assert len(bytes.fromhex(row['value']))==32
        lifted.append(row)
    else:
        for k in ['oracle','queries','log_inv_rate']:row[k]=int(row[k])
        row['dims']=[list(map(int,x.split(':'))) for x in row['dims'].split(',')]
        assert len(bytes.fromhex(row['point']))==32*sum(row['dims'][0])
        assert len(bytes.fromhex(row['value']))==len(bytes.fromhex(row['root']))==32
        assert (row['queries'],row['log_inv_rate'])==(149,3)
        reduced.append(row)
assert [x['oracle'] for x in reduced]==[0,1,2]
counts=collections.Counter(x['oracle'] for x in lifted)
for label in [0,1,2]:assert [x['index'] for x in lifted if x['oracle']==label]==list(range(counts[label]))
vk=(d/'native-after/verifier/vk.bin').read_bytes()
assert reduced[1]['root']==vk[43:75].hex() and reduced[2]['root']==vk[83:115].hex()
raw=(d/'native-after/verifier/proof.bin').read_bytes();pos=16
for i in range(11):n=int.from_bytes(raw[pos:pos+4],'little');pos+=4;start=pos;pos+=n
assert reduced[0]['root']==raw[start:start+32].hex()
result=dict(encoding='F256 canonical 32-byte little-endian lo-K followed by hi-K; points concatenate coordinates',scope='All active lifted committed claims printed by the exact native prover. Current virtual commitments remain; virtual-discharge premises remain open.',counts=dict(sorted(counts.items())),lifted=lifted,reduced_statements=reduced)
(d/'lifted-inventory.json').write_text(json.dumps(result,indent=2)+'\n')
summary=dict(counts=result['counts'],total=len(lifted),codes={str(label):dict(sorted(collections.Counter(x['code'] for x in lifted if x['oracle']==label).items())) for label in [0,1,2]},reduced_statements=reduced,scope=result['scope'])
(d/'inventory-summary.json').write_text(json.dumps(summary,indent=2)+'\n')
print('LIFTED_INVENTORY_CAPTURED',json.dumps(dict(total=len(lifted),counts=result['counts'],reduced_statements=len(reduced))))
