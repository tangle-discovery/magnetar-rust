#!/usr/bin/env python3
"""Calibrate explicit lifted parsing against baseline bytes and malformed tags."""
import hashlib
import json
from pathlib import Path
from wire_anatomy import parse, Invalid, EMBEDDED_K


def main():
    own = Path(__file__).resolve().parent
    d = own / 'artifacts/fresh-e20'
    proof, vk = (d/'proof.bin').read_bytes(), (d/'vk.bin').read_bytes()
    old = parse(proof, vk)
    full = parse(proof, vk, memory_field_bits=256)
    assert old['stages'] == full['stages'] and old['spans'] == full['spans']
    stages, rejected = {}, 0
    for stage in sorted(EMBEDDED_K):
        s = next(s for s in old['spans'] if s['component'].startswith(stage+'/') and s['kind']=='field256')
        p = bytearray(proof); p[s['offset']+16] ^= 1
        try:
            parse(p,vk)
        except Invalid:
            rejected += 1
        else:
            raise AssertionError('subfield ruler accepted nonzero limb')
        new = parse(p,vk,memory_field_bits=256)
        assert new['total']==old['total'] and new['spans']==old['spans']
        stages[stage]=dict(offset=s['offset']+16,mutated_proof_sha256=hashlib.sha256(p).hexdigest())
    tags = [s for s in old['spans'] if s['component'].endswith('/fresh.present')]
    for tag in tags:
        for value in [2,3,255]:
            p=bytearray(proof);p[tag['offset']:tag['offset']+4]=value.to_bytes(4,'little')
            for bits in [128,256]:
                try:
                    parse(p,vk,memory_field_bits=bits)
                except Invalid:
                    rejected += 1
                else:
                    raise AssertionError('parser accepted noncanonical tag')
    result=dict(verdict='LIFTED PARSER CALIBRATION PASS',proof_sha256=old['proof_sha256'],
                T=old['T'],retired=old['retired'],bytes=old['total'],lifted_high_limb_cases=stages,
                malformed_cases_rejected=rejected,noncanonical_tags=len(tags)*3*2,
                scope='structural decoder only; artificial high limbs are not valid cryptographic proofs')
    (own/'artifacts/f256-parser-calibration.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result,sort_keys=True))


if __name__=='__main__':
    main()
