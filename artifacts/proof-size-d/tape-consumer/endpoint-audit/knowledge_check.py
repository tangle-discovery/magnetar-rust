"""Recheck captured endpoint evidence from fenced Knowledge pages, without Git/network.

This re-executes the fail-closed adapter and verifies capture identities. Native proof
generation is independently rerunnable with run.py and its frozen git/toolchain prerequisites.
"""
import base64, gzip, hashlib, json
from pathlib import Path

HERE=Path(__file__).resolve().parent
def file(name):
    page=(HERE/(name+'.md')).read_text()
    body=page.split('```',1)[1].split('\n',1)[1].rsplit('```',1)[0]
    return body.encode()
def unpack(name): return gzip.decompress(base64.b64decode(file(name+'.gz.b64')))
def main():
    receipt=json.loads(file('adapter-evidence.json'))
    for name,digest in receipt['files'].items():
        assert hashlib.sha256(file(name)).hexdigest()==digest,'source/evidence identity '+name
    registry=unpack('registry.json'); rows=json.loads(registry)
    assert hashlib.sha256(registry).hexdigest()==receipt['unpacked']['registry.json']
    expected=json.loads(unpack('controls.json'))
    scope={};exec(compile(file('audit.py'),'fenced:audit.py','exec'),scope)
    actual=scope['run_controls'](rows);assert actual==expected
    assert (actual['current_honest_endpoints'],actual['design_honest_factors'],actual['rejected'])==(130,22,884)
    stage=next(x for x in rows if x['type']=='summary');c3=next(x for x in rows if x['type']=='c3-summary')
    assert (stage['retired'],stage['log_t'],stage['base_occurrences'],stage['direct'],stage['public_finals'])==(35,8,60,5,122)
    assert (c3['retired'],c3['log_t'],c3['source_mle_checks'])==(35,6,65)
    ecin=next(x for x in rows if x['type']=='equation-control');assert len(ecin['constraint_violations'])==12
    gap=next(x for x in rows if x['type']=='dependency-gap')
    assert gap['s1_column_references']==[1]*4+[0]*60 and gap['s2_column_references']==[0]*64
    freeze=json.loads(file('source-freeze.json')); assert freeze['source']==receipt['production_source'] and freeze['checked_git_blobs']==1122
    native=json.loads(file('receipt.json'));assert native['source_commit']==receipt['production_source']
    assert native['artifacts']['native.bin']['sha256']==receipt['native_binary_sha256']
    assert actual['established_bits']==0 and actual['full_system_knowledge']=='UNKNOWN'
    print('KNOWLEDGE ENDPOINT ADAPTER PASS current=130 design=22 rejected=884; production virtual binding OPEN')
if __name__=='__main__': main()
