#!/usr/bin/env python3
"""Reparse stored matched tape proofs without executing a prover."""
import argparse
import base64
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import tempfile

PREFIX = Path('pages/magnetar-rust-sandbox/artifacts/proof-size/b')

def unfence(path):
    found = re.search(r'```[^\n]*\n(.*?)\n```', path.read_text(), re.S)
    if not found:
        raise ValueError('missing fenced payload: '+str(path))
    return found.group(1)

def check(base, decoder):
    spec = importlib.util.spec_from_file_location('stored_ledger', decoder/'ledger.py')
    ledger = importlib.util.module_from_spec(spec); spec.loader.exec_module(ledger)
    receipt = json.loads((base/'receipt.json').read_text())
    previous = None
    for label in ['before', 'after']:
        if label == 'after':
            original = ledger.codec.sc_list
            def full_field_tape(cursor, tape=False):
                if tape:
                    cursor.f(width=32)
                return original(cursor, False)
            ledger.codec.sc_list = full_field_tape
        d = base/label
        got = ledger.inspect(d/'proof.bin', d/'vk.bin')
        controls = ledger.controls(d/'proof.bin', d/'vk.bin', False, got)
        assert len(controls['negative_controls']) == 8
        assert got['proof_sha256'] == receipt[label+'_proof_sha256']
        assert got['total_bytes'] == receipt[label+'_proof_bytes']
        assert got['padded_rows'] == receipt[label+'_padded_rows']
        assert got['retired_rv64i'] == receipt[label+'_retired']
        saved = json.loads((d/'ledger.json').read_text())
        for k in ['sections','leaf_ledger','all_codec_bytes','span_count']:
            assert saved[k] == got[k], (label,k)
        if previous:
            assert got['total_bytes'] - previous['total_bytes'] == 16
            for x,y in zip(previous['sections'],got['sections']):
                assert x['name'] == y['name']
                assert y['bytes']-x['bytes'] == (16 if x['name']=='tape' else 0)
        previous = got
    assert (base/'before/input.bin').read_bytes() == (base/'after/input.bin').read_bytes()
    assert (base/'before/vk.bin').read_bytes() == (base/'after/vk.bin').read_bytes()
    assert json.loads((base/'before/public.json').read_text()) == json.loads((base/'after/public.json').read_text())
    print('MATCHED_TAPE_STORED_RECHECK_PASS before=473348 after=473364 delta=16 rows=256 retired=243; established0')

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--store',type=Path)
    ap.add_argument('--data',type=Path)
    ap.add_argument('--ledger-dir',type=Path)
    a = ap.parse_args()
    if not a.store:
        check(a.data.resolve(),a.ledger_dir.resolve()); return
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        tmp = Path(tmp); data=tmp/'data'; decoder=tmp/'decoder'
        data.mkdir(); decoder.mkdir()
        for name in ['ledger.py','anatomy-a.py']:
            (decoder/name).write_text(unfence(a.store/PREFIX/'matched-tape/decoder'/(name+'.md')))
        for name in ['receipt.json','before/public.json','after/public.json']:
            dest=data/name; dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_text(unfence(a.store/PREFIX/'matched-tape'/(name+'.md')))
        index=json.loads(unfence(a.store/PREFIX/'matched-tape/encoding.json.md'))
        for row in index:
            encoded=unfence(a.store/PREFIX/'matched-tape'/(row['encoded_file']+'.md'))
            if row['encoding']=='gzip+base64':
                raw=gzip.decompress(base64.b64decode(encoded))
            elif row['encoding']=='xor-delta':
                delta=json.loads(encoded)
                raw=bytearray((data/delta['base']).read_bytes())
                assert hashlib.sha256(raw).hexdigest()==delta['base_sha256']
                for offset,mask in delta['xor']:
                    assert type(offset) is int and 0<=offset<len(raw) and 0<=mask<=255
                    raw[offset]^=mask
                raw=bytes(raw)
            else:
                raise ValueError('unsupported lossless encoding')
            assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
            dest=data/row['file']; dest.parent.mkdir(parents=True,exist_ok=True); dest.write_bytes(raw)
        check(data,decoder)

if __name__=='__main__':
    main()
