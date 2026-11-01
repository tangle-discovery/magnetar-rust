#!/usr/bin/env python3
"""Compare full native-bound accounting with lead47cb549 opening-only execution."""
import json
import subprocess
import account as a
from import_lead import protocol_digest
from table_controls import validate

EXPECTED_TREE='5d4161788c3fbfeb513b9f2ea1024f366823ee94'
EXPECTED_PROTOCOL='10f3a6930e5a026cbd6ce21c1bbabc46475c0dabac6f1537ddf2915a47c3e1a7'


def main():
    lead=json.loads((a.BASE/'lead-opening-47cb549.json').read_text())
    folder=a.BASE/'lead-current-e20'
    ours=json.loads((folder/'account.json').read_text())
    validate((folder/'proof.bin').read_bytes(),ours,ours['geometry'])
    native=subprocess.run([str(a.BASE/'decode'),str(folder/'proof.bin'),str(folder/'vk.bin'),str(folder/'public.json')],capture_output=True,text=True)
    assert native.returncode==0,native.stderr
    tree=subprocess.check_output(['git','rev-parse','HEAD^{tree}'],cwd=a.ROOT,text=True).strip()
    assert tree==EXPECTED_TREE
    assert protocol_digest(a.ROOT)==EXPECTED_PROTOCOL
    assert lead['proof_sha256']==ours['proof_sha256']
    mosaic=next(s for s in ours['sections'] if s['name']=='Mosaic')
    assert lead['Mosaic_bytes']==mosaic['bytes']
    assert lead['opening_ranges']==ours['geometry']['opening_ranges']
    assert lead['categories']==mosaic['categories']
    own_leaves=[]
    for leaf in ours['leaves']:
        if mosaic['start']<=leaf['start']<mosaic['end']:
            leaf=dict(leaf)
            assert leaf['label'].startswith('proof/')
            leaf['label']=leaf['label'][6:]
            own_leaves.append(leaf)
    assert lead['leaves']==own_leaves
    result={'verdict':'LEAD_CURRENT_OPENING_RECONCILED','full_source_tree':tree,'protocol_files_sha256':EXPECTED_PROTOCOL,
            'producer_source_commit':lead['source'],'independent_source_commit':ours['commit'],
            'proof_bytes':ours['proof_bytes'],'proof_sha256':ours['proof_sha256'],
            'Mosaic_bytes':mosaic['bytes'],'opening_bytes':lead['opening_bytes'],
            'opening_ranges':lead['opening_ranges'],'Mosaic_categories':mosaic['categories'],
            'full_proof_categories':ours['categories'],'native_statement_geometry':ours['geometry'],
            'matching_Mosaic_leaves':len(own_leaves),
            'scope':'exact source-tree and full proof native roundtrip plus verify; lead opening-only parser independently executed, not a separate parser implementation',
            'target_security_bits':120,'manifest_security_bits':0,'whole_system_acceptance':'UNESTABLISHED'}
    (a.BASE/'lead-reconciliation.json').write_text(json.dumps(result,indent=2)+'\n')
    print('LEAD_CURRENT_OPENING_RECONCILED',ours['proof_bytes'],mosaic['bytes'],*(lead['opening_bytes'][k] for k in ['G','ROM','RAM0']),len(own_leaves),'matching leaves')


if __name__=='__main__':main()
